package com.dearlavion.authentication.auth;

import com.dearlavion.authentication.auth.request.ForgotPasswordRequest;
import com.dearlavion.authentication.auth.request.ResetPasswordRequest;
import com.dearlavion.authentication.auth.request.UpdateEmailRequest;
import com.dearlavion.authentication.auth.request.VerifyGoogleRequest;
import com.dearlavion.authentication.auth.request.VerifyRequest;
import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.auth.response.LoginResponse;
import com.dearlavion.authentication.auth.response.VerifyResult;
import com.dearlavion.authentication.common.exception.BadRequestException;
import com.dearlavion.authentication.common.exception.ForbiddenException;
import com.dearlavion.authentication.common.exception.UnauthorizedException;
import com.dearlavion.authentication.security.JwtTokenService;
import com.dearlavion.authentication.superadmin.Role;
import com.dearlavion.authentication.security.TokenClaims;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.model.AuthType;
import com.dearlavion.authentication.user.model.User;
import com.dearlavion.authentication.user.UserService;
import com.dearlavion.authentication.user.request.UserVoRequest;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.Set;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final UserService userService;
    private final AuthService authService;
    private final JwtTokenService jwtTokenService;
    private final PasswordResetService passwordResetService;
    private final GoogleVerifierService googleVerifier;
    private final AuthMapper authMapper;
    private final TenantService tenants;
    private final AccessService access;
    private final UserRouteGuard userRouteGuard;

    @Value("${app.google-enabled}")
    private boolean googleEnabled;

    @Value("${app.provision-secret}")
    private String provisionSecret;

    @Value("${app.jwt-expires-in-seconds}")
    private long jwtExpiresInSeconds;

    /** Privileged-role assignment is allowed only with a matching X-Provision-Secret (fail closed
     * if no secret is configured). Keeps the public signup endpoint from self-granting admin. */
    private boolean canProvision(String secret) {
        return provisionSecret != null && !provisionSecret.isBlank() && provisionSecret.equals(secret);
    }

    /** The role a caller may actually be given: privileged ones need the provision secret, and SUPERADMIN additionally
     * only exists in the security tenant. Anything else falls back to USER; a role the customer can't assign is refused. */
    private String grantableRole(String wanted, String customer, String secret) {
        if (wanted == null || wanted.isBlank() || !canProvision(secret)) return tenants.defaultUserRole(customer);
        if (Role.SUPERADMIN.equals(wanted)) return tenants.isSecurityTenant(customer) ? Role.SUPERADMIN : Role.USER;
        Role role = access.findRole(wanted);
        if (role == null || !role.availableTo(customer)) throw new BadRequestException("Unknown role: " + wanted);
        return wanted;
    }

    private AuthType parseType(String typeParam) {
        if (typeParam == null || typeParam.isBlank()) return AuthType.SIMPLE;
        try {
            return AuthType.valueOf(typeParam.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("Unsupported login type");
        }
    }

    @PostMapping("/register")
    public Map<String, String> register(
            @RequestHeader(value = "X-Customer", required = false) String customer,
            @RequestBody UserVoRequest request,
            @RequestHeader(value = "X-Provision-Secret", required = false) String provisionSecretHeader,
            @RequestParam(value = "type", required = false) String typeParam,
            @RequestParam(value = "googleToken", required = false) String googleToken
    ) {
        AuthType type = googleEnabled ? parseType(typeParam) : AuthType.SIMPLE;
        if (type == AuthType.GOOGLE && googleToken != null) request = request.withGoogleToken(googleToken);

        request = request.withRole(grantableRole(request.role(), customer, provisionSecretHeader));

        AuthStrategy strategy = authService.resolve(type);
        User user = strategy.register(request, customer);
        authService.sendNewUserWelcomeEmail(user);
        return Map.of("message", "User registered successfully", "user", user.getUsername());
    }

    @PatchMapping("/user/{username}")
    public Map<String, String> updateUser(
            @RequestHeader(value = "X-Customer", required = false) String customer,
            @PathVariable String username,
            @RequestBody UserVoRequest u,
            @RequestHeader(value = "X-Provision-Secret", required = false) String provisionSecretHeader,
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestHeader(value = "X-Service-Key", required = false) String serviceKeyHeader
    ) {
        // Superadmin accounts are stricter: neither the service key nor their own token is enough to change one, so a
        // leaked key or access token can't move a superadmin's email and then reset the password to another inbox.
        if (tenants.isSecurityTenant(customer) && !canProvision(provisionSecretHeader)) {
            throw new ForbiddenException("Not allowed for this tenant");
        }
        userRouteGuard.assertMayAccess(customer, username, authHeader, serviceKeyHeader, provisionSecretHeader);
        // Role changes are gated by the same secret; without it, ignore any activeProfile in the
        // body (other profile fields still update).
        if (u.role() != null) {
            String granted = canProvision(provisionSecretHeader) ? grantableRole(u.role(), customer, provisionSecretHeader) : null;
            // A role the caller may not grant (SUPERADMIN outside the security tenant) is ignored, not downgraded.
            u = u.withRole(Role.USER.equals(granted) && !Role.USER.equals(u.role()) ? null : granted);
        }
        User updated = userService.updateUser(customer, username, u);
        return Map.of("message", "User updated successfully", "username", updated.getUsername());
    }

    @GetMapping("/user/{username}")
    public com.dearlavion.authentication.user.response.UserView getUser(
            @RequestHeader(value = "X-Customer", required = false) String customer,
            @PathVariable String username,
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestHeader(value = "X-Service-Key", required = false) String serviceKeyHeader,
            @RequestHeader(value = "X-Provision-Secret", required = false) String provisionSecretHeader
    ) {
        userRouteGuard.assertMayAccess(customer, username, authHeader, serviceKeyHeader, provisionSecretHeader);
        User user = userService.loadByUsernameOrThrow(customer, username);
        return userService.toView(customer, user);
    }

    /** Self-service: update the CALLING user's own email. Unlike PATCH /auth/user/{username}
     * above (which also accepts backend secrets, see {@link UserRouteGuard}), this resolves the target user from the caller's own verified JWT, never
     * from client input, so an authenticated caller can only ever edit their own account. */
    @PatchMapping("/me")
    public com.dearlavion.authentication.user.response.UserView updateMe(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestBody UpdateEmailRequest body
    ) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            throw new UnauthorizedException("Authentication required");
        }
        TokenClaims claims = jwtTokenService.verifyToken(authHeader.substring(7));
        if (claims == null || claims.customer() == null) {
            throw new UnauthorizedException("Invalid or expired token");
        }
        if (body == null || body.email() == null || body.email().isBlank()) {
            throw new BadRequestException("Email is required");
        }
        User updated = userService.updateUser(claims.customer(), claims.username(),
                new UserVoRequest(null, null, null, body.email(), null, null, null, null, null));
        return userService.toView(claims.customer(), updated);
    }

    @PostMapping("/login")
    public LoginResponse login(
            @RequestHeader(value = "X-Customer", required = false) String customer,
            @RequestBody UserVoRequest request,
            @RequestParam(value = "type", required = false) String typeParam
    ) {
        AuthType type = googleEnabled ? parseType(typeParam) : AuthType.SIMPLE;
        AuthStrategy strategy = authService.resolve(type);
        User user = strategy.authenticate(request, customer);
        userService.assertCanSignIn(user);
        // A project's token lasts its session length; superadmin tokens keep the configured lifetime.
        long ttl = tenants.isSecurityTenant(customer) ? jwtExpiresInSeconds : tenants.sessionLength(customer).toSeconds();
        String token = jwtTokenService.generateToken(user.getUsername(), customer, user.getId(), user.getRole(), access.permissionsOf(customer, user), ttl);
        return new LoginResponse(token, authMapper.toLoginUserView(user, customer));
    }

    @PostMapping("/forgot-password")
    public Map<String, String> forgotPassword(
            @RequestHeader(value = "X-Customer", required = false) String customer,
            @RequestParam(value = "email", required = false) String emailParam,
            @RequestBody(required = false) ForgotPasswordRequest body
    ) {
        // A JSON body keeps the address out of access logs; the query parameter stays for existing clients.
        tenants.assertCustomer(customer);
        passwordResetService.initiateReset(customer, body != null && body.email() != null ? body.email() : emailParam);
        return Map.of("message", "If an account exists, a reset link was sent.");
    }

    @PostMapping("/reset-password")
    public Map<String, String> resetPassword(@RequestBody ResetPasswordRequest body) {
        if (body == null || body.token() == null || body.token().isBlank()
                || body.newPassword() == null || body.newPassword().isBlank()) {
            throw new BadRequestException("Invalid or expired token");
        }
        try {
            passwordResetService.resetPassword(body.token(), body.newPassword());
        } catch (BadRequestException e) {
            throw e;
        } catch (Exception e) {
            throw new BadRequestException("Invalid or expired token");
        }
        return Map.of("message", "Password reset successful");
    }

    @PostMapping("/verify")
    public VerifyResult verify(@RequestBody VerifyRequest req) {
        String token = req != null ? req.token() : null;
        if (token == null || token.isBlank()) {
            throw new BadRequestException("Token missing", Map.of("valid", false, "error", "Token missing"));
        }
        TokenClaims claims = jwtTokenService.verifyToken(token);
        if (claims == null || claims.customer() == null) {
            throw new UnauthorizedException("Invalid token", Map.of("valid", false));
        }
        User user;
        try {
            user = userService.findByUsername(claims.customer(), claims.username());
        } catch (Exception e) {
            user = null;
        }
        if (user == null || !userService.canSignIn(user)) {
            throw new UnauthorizedException("Invalid token", Map.of("valid", false));
        }
        // activeProfile (role) and customer (tenant) are additive — existing consumers ignore
        // them; store-engine uses the role for admin authz and the customer for tenant enforcement.
        Role role = access.findRole(user.getRole());
        Set<String> permissions = access.permissionsOf(claims.customer(), user, role);
        return new VerifyResult(true, claims.username(), user.getEmail(), user.getId(), Role.typeOf(user.getRole(), role), claims.customer(),
                AccessService.legacyPermission(permissions), user.getRole(), List.copyOf(permissions));
    }

    @PostMapping("/verify-google")
    public Map<String, String> verifyGoogle(@RequestBody VerifyGoogleRequest body) {
        if (body == null || body.idToken() == null || body.idToken().isBlank()) {
            throw new BadRequestException("Google token missing");
        }
        GoogleIdToken.Payload payload = googleVerifier.verify(body.idToken());
        return Map.of("email", payload.getEmail());
    }
}

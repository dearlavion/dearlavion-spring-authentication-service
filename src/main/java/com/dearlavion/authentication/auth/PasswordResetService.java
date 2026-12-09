package com.dearlavion.authentication.auth;

import com.dearlavion.authentication.common.exception.BadRequestException;
import com.dearlavion.authentication.common.exception.UnauthorizedException;
import com.dearlavion.authentication.security.JwtTokenService;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.UserService;
import com.dearlavion.authentication.user.model.AuthType;
import com.dearlavion.authentication.user.model.User;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Password reset by email. Superadmins (the security tenant) and projects with a configured reset page get the email from
 * this service ({@link ResetMailer}); other project tenants keep the RESET_PASSWORD event that notification-service consumes.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PasswordResetService {

    private static final int MIN_EMAILED_PASSWORD = 8;
    /** At most one reset email per account in this window (per instance), so the form can't flood an inbox. */
    private static final Duration COOLDOWN = Duration.ofSeconds(60);

    private final UserService userService;
    private final JwtTokenService jwtTokenService;
    private final AuthService authService;
    private final TenantService tenants;
    private final ResetMailer mailer;
    private final ConcurrentMap<String, Instant> lastSent = new ConcurrentHashMap<>();

    /** Starts the reset flow. Silently does nothing if the email is unknown, so the response never
     * reveals whether an account exists. */
    public void initiateReset(String customer, String email) {
        if (email == null || email.isBlank()) throw new BadRequestException("Email is required");
        // These logs say what happened without the address, username or token. The response never differs.
        log.info("Password reset requested for tenant '{}'", customer);
        User user = userService.findByEmail(customer, email.trim());
        if (user == null) user = userService.findByEmail(customer, email.trim().toLowerCase(Locale.ROOT));
        if (user == null) {
            log.info("Password reset skipped: no account in tenant '{}' matches that email", customer);
            return;
        }
        // A customer's reset links last its own timeout; the superadmin's keep the configured lifetime.
        boolean security = tenants.isSecurityTenant(customer);
        long minutes = security ? mailer.defaultTtlMinutes() : tenants.verificationLength(customer).toMinutes();
        String token = jwtTokenService.generatePasswordResetToken(user.getUsername(), customer, fingerprint(user), minutes * 60);
        String resetUrl = emailedResetUrl(customer);
        if (resetUrl == null) {
            authService.sendResetPasswordEvent(user, token);
        } else if (!userService.canSignIn(user)) {
            log.info("Password reset email skipped: the account is inactive or not approved");
        } else if (!claimSendSlot(customer + "/" + user.getUsername())) {
            log.info("Password reset email skipped: one was already requested in the last {} seconds", COOLDOWN.toSeconds());
        } else {
            String subject = tenants.isSecurityTenant(customer) ? "Reset your Dear Lavion Security password" : "Reset your password";
            mailer.send(user.getEmail(), user.getUsername(), token, resetUrl, subject, minutes);
        }
    }

    /**
     * Invites a user created without a password: a single-use link to choose one, which also activates the account. It never
     * expires (the customer's timeout is for password-reset links). Customers with no reset page configured get the RESET_PASSWORD
     * event instead.
     */
    public void invite(String customer, User user) {
        String token = jwtTokenService.generatePasswordResetToken(user.getUsername(), customer, fingerprint(user), null);
        String url = emailedResetUrl(customer);
        if (url == null) {
            authService.sendResetPasswordEvent(user, token);
        } else if (!claimSendSlot(customer + "/" + user.getUsername())) {
            throw new BadRequestException("An invitation was sent a moment ago; wait a minute before sending another");
        } else {
            mailer.sendInvite(user.getEmail(), user.getUsername(), token, url);
        }
    }

    /** Resets the password given a valid reset token. Throws 401 if the token is invalid, expired or already used.
     * The customer/tenant is taken from the token claim, so no header is needed here. */
    public void resetPassword(String token, String newPassword) {
        JwtTokenService.ResetClaims claims = jwtTokenService.validatePasswordResetToken(token);
        if (claims.customer() == null) throw invalid();
        boolean superadmin = tenants.isSecurityTenant(claims.customer());
        User user = userService.loadByUsernameOrThrow(claims.customer(), claims.username());
        // A superadmin link is always single-use; a project token without a fingerprint (v1/v2) is still accepted.
        if (claims.fingerprint() == null ? superadmin : !claims.fingerprint().equals(fingerprint(user))) throw invalid();
        if (emailedResetUrl(claims.customer()) != null && newPassword.length() < MIN_EMAILED_PASSWORD) {
            throw new BadRequestException("Password must be at least " + MIN_EMAILED_PASSWORD + " characters");
        }
        // The first password of an invited account (never had one, not active yet) is what confirms the email: it activates it.
        boolean invited = user.getPassword() == null && !user.isActive() && user.getType() == AuthType.SIMPLE;
        if (!userService.replacePassword(claims.customer(), user, newPassword)) throw invalid();
        if (invited) userService.setActive(claims.customer(), claims.username(), true);
    }

    /** The reset page this service emails a tenant's users to, or null if the tenant's emails are sent elsewhere. */
    private String emailedResetUrl(String customer) {
        return tenants.isSecurityTenant(customer) ? mailer.securityResetUrl() : mailer.projectResetUrl(customer);
    }

    private boolean claimSendSlot(String account) {
        Instant now = Instant.now();
        Instant slot = lastSent.compute(account, (k, last) -> last == null || last.plus(COOLDOWN).isBefore(now) ? now : last);
        return slot == now;
    }

    private static UnauthorizedException invalid() {
        return new UnauthorizedException("Invalid or expired token");
    }

    private static String fingerprint(User user) {
        try {
            String hash = user.getPassword() == null ? "" : user.getPassword();
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(hash.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

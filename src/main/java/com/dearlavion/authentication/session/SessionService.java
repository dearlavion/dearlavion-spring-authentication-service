package com.dearlavion.authentication.session;

import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.common.exception.UnauthorizedException;
import com.dearlavion.authentication.security.JwtTokenService;
import com.dearlavion.authentication.session.SessionDtos.ProfileView;
import com.dearlavion.authentication.session.SessionDtos.SessionResponse;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.model.User;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;

/** Cookie sessions: a short access token plus a rotating refresh token kept (hashed) in the tenant's database. */
@Service
@RequiredArgsConstructor
public class SessionService {

    /** The JSON body plus the raw refresh token destined for the cookie. */
    public record Session(SessionResponse response, String refreshToken, Duration ttl) {}

    private static final SecureRandom RANDOM = new SecureRandom();

    private final TenantService tenants;
    private final JwtTokenService jwtTokenService;
    private final AccessService access;

    @Value("${app.session-access-ttl-seconds}")
    private long accessTtlSeconds;

    @Value("${app.session-refresh-ttl-days}")
    private long refreshTtlDays;

    /**
     * How long a session lasts without being refreshed: the project's own session length. Superadmins aren't a project,
     * so the security tenant keeps the configured refresh TTL.
     */
    public Duration refreshTtl(String customer) {
        return tenants.isSecurityTenant(customer) ? Duration.ofDays(refreshTtlDays) : tenants.sessionLength(customer);
    }

    public Session start(User user, String customer) {
        String raw = newOpaqueToken();
        var db = tenants.db(customer);
        Duration ttl = refreshTtl(customer);
        db.insert(new RefreshToken(user.getId(), sha256(raw), Instant.now().plus(ttl)));
        long accessTtl = Math.min(accessTtlSeconds, ttl.toSeconds());
        String token = jwtTokenService.generateToken(user.getUsername(), customer, user.getId(), user.getRole(), access.permissionsOf(customer, user), accessTtl);
        return new Session(new SessionResponse(token, accessTtl, profile(user, customer)), raw, ttl);
    }

    /** Rotates: the presented token is revoked and a new session issued. */
    public Session refresh(String rawRefreshToken, String customer) {
        var db = tenants.db(customer);
        RefreshToken token = db.findOne(Query.query(Criteria.where("tokenHash").is(sha256(rawRefreshToken))), RefreshToken.class);
        if (token == null || !token.isActive()) throw new UnauthorizedException("Session expired, please log in again");
        token.revoke();
        db.save(token);
        User user = db.findById(token.getUserId(), User.class);
        if (user == null || !user.isActive() ) throw new UnauthorizedException("Session expired, please log in again");
        return start(user, customer);
    }

    public void logout(String rawRefreshToken, String customer) {
        var db = tenants.db(customer);
        RefreshToken token = db.findOne(Query.query(Criteria.where("tokenHash").is(sha256(rawRefreshToken))), RefreshToken.class);
        if (token != null) {
            token.revoke();
            db.save(token);
        }
    }

    public ProfileView profile(User u, String customer) {
        return new ProfileView(u.getId(), u.getUsername(), u.getEmail(), u.getFirstname(), u.getLastname(),
                u.getImage(), access.accountType(u), customer);
    }

    static String newOpaqueToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

package com.dearlavion.authentication.security;

import com.dearlavion.authentication.common.exception.UnauthorizedException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.Key;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

// Issues and verifies JWTs (HS256); app.jwt-secret-base64 has no default and must be real (F-01).
@Service
public class JwtTokenService {

    private static final String CLAIM_USERNAME = "username";
    private static final String CLAIM_CUSTOMER = "customer";
    private static final String CLAIM_USER_ID = "uid";
    private static final String CLAIM_TYPE = "type";
    private static final String TYPE_PASSWORD_RESET = "PASSWORD_RESET";
    private static final String CLAIM_PASSWORD_FINGERPRINT = "pwf";

    private static final int MIN_KEY_BYTES = 32;
    private static final int HMAC_BLOCK_SIZE_BYTES = 64;

    // Digest of the HMAC-normalised retired key: zero-extending it to the block size yields the same HMAC.
    private static final byte[] DENYLISTED_KEY_SHA256 = HexFormat.of().parseHex(
            "b686f0dbad29e5c277bd6ad193fcf89cc0e6a13c2a953238c7479b8df4a6a3eb");

    private final Key key;
    private final long expiresInSeconds;
    private final long resetExpiresInSeconds;

    public JwtTokenService(
            @Value("${app.jwt-secret-base64}") String secretBase64,
            @Value("${app.jwt-expires-in-seconds}") long expiresInSeconds,
            @Value("${app.jwt-reset-expires-in-seconds}") long resetExpiresInSeconds
    ) {
        this.key = Keys.hmacShaKeyFor(validateAndDecode(secretBase64));
        this.expiresInSeconds = expiresInSeconds;
        this.resetExpiresInSeconds = resetExpiresInSeconds;
    }

    private static byte[] validateAndDecode(String secretBase64) {
        if (secretBase64 == null || secretBase64.isBlank()) {
            throw new JwtSigningKeyMisconfiguredException("must be set (JWT_SECRET is unset or blank)");
        }
        byte[] decoded;
        try {
            decoded = Decoders.BASE64.decode(secretBase64.trim());
        } catch (RuntimeException e) {
            throw new JwtSigningKeyMisconfiguredException("must be valid base64");
        }
        if (decoded.length < MIN_KEY_BYTES) {
            throw new JwtSigningKeyMisconfiguredException(
                    "must decode to at least " + MIN_KEY_BYTES + " bytes (HS256 needs a 256-bit key)");
        }
        if (MessageDigest.isEqual(sha256(normaliseHmacKey(decoded)), DENYLISTED_KEY_SHA256)) {
            throw new JwtSigningKeyMisconfiguredException(
                    "must not be the retired v1/v2 default key — it is public in git history and no longer safe to use");
        }
        return decoded;
    }

    // RFC 2104 HMAC key normalisation: keys longer than the block size are hashed first, then every
    // key is right-zero-padded to the block size. Keys that normalise the same produce the same HMAC.
    private static byte[] normaliseHmacKey(byte[] key) {
        byte[] base = key.length > HMAC_BLOCK_SIZE_BYTES ? sha256(key) : key;
        byte[] padded = new byte[HMAC_BLOCK_SIZE_BYTES];
        System.arraycopy(base, 0, padded, 0, base.length);
        return padded;
    }

    private static byte[] sha256(byte[] value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    /** Login token, stamped with the caller's customer/tenant. */
    public String generateToken(String username, String customer) {
        return generateToken(username, customer, null, expiresInSeconds);
    }

    /**
     * Login token that also carries the user's id ({@code uid}, ignored by v1/v2 verification) and a
     * caller-chosen lifetime, so a session can use a short-lived access token plus a refresh token.
     */
    public String generateToken(String username, String customer, String userId, long ttlSeconds) {
        return generateToken(username, customer, userId, null, null, ttlSeconds);
    }

    /**
     * As above, plus the user's {@code role} and effective {@code permissions} as they were when the token was issued. They are a
     * convenience for clients: servers must still check live (POST /auth/verify), since a change doesn't reach tokens already issued.
     */
    public String generateToken(String username, String customer, String userId, String role, java.util.Collection<String> permissions, long ttlSeconds) {
        Map<String, Object> claims = new HashMap<>();
        if (role != null) claims.put("role", role);
        if (permissions != null) claims.put("permissions", new java.util.ArrayList<>(permissions));
        claims.put(CLAIM_USERNAME, username);
        claims.put(CLAIM_CUSTOMER, customer);
        if (userId != null) claims.put(CLAIM_USER_ID, userId);
        Date now = new Date();
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(username)
                .setIssuedAt(now)
                .setExpiration(new Date(now.getTime() + ttlSeconds * 1000))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    /** Verify a login token and return its claims, or null if invalid/expired. */
    public TokenClaims verifyToken(String token) {
        try {
            Claims claims = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
            // Reset tokens share the signing key, so they must be refused here or they would work as a login.
            if (TYPE_PASSWORD_RESET.equals(claims.get(CLAIM_TYPE, String.class))) return null;
            String username = claims.getSubject() != null ? claims.getSubject() : claims.get(CLAIM_USERNAME, String.class);
            if (username == null) return null;
            List<String> permissions = claims.get("permissions", List.class);
            return new TokenClaims(username, claims.get(CLAIM_CUSTOMER, String.class), claims.get(CLAIM_USER_ID, String.class),
                    claims.get("role", String.class), permissions == null ? null : List.copyOf(permissions));
        } catch (Exception e) {
            return null;
        }
    }

    public String generatePasswordResetToken(String username, String customer) {
        return generatePasswordResetToken(username, customer, null);
    }

    /** {@code fingerprint} identifies the password being replaced, so the token stops working once it has changed. */
    public String generatePasswordResetToken(String username, String customer, String fingerprint) {
        return generatePasswordResetToken(username, customer, fingerprint, resetExpiresInSeconds);
    }

    /** As above, living {@code ttlSeconds}; {@code null} means it never expires (an invitation: it is still single-use). */
    public String generatePasswordResetToken(String username, String customer, String fingerprint, Long ttlSeconds) {
        Date now = new Date();
        io.jsonwebtoken.JwtBuilder builder = Jwts.builder()
                .claim(CLAIM_PASSWORD_FINGERPRINT, fingerprint)
                .setSubject(username)
                .claim(CLAIM_TYPE, TYPE_PASSWORD_RESET)
                .claim(CLAIM_CUSTOMER, customer)
                .setIssuedAt(now);
        if (ttlSeconds != null) builder.setExpiration(new Date(now.getTime() + ttlSeconds * 1000));
        return builder.signWith(key, SignatureAlgorithm.HS256).compact();
    }

    /** A verified reset token. {@code fingerprint} is null on tokens issued before it existed (and by v1/v2). */
    public record ResetClaims(String username, String customer, String fingerprint) {}

    /** Validates a reset token and returns what it carries, or throws 401. */
    public ResetClaims validatePasswordResetToken(String token) {
        Claims claims;
        try {
            claims = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
        } catch (Exception e) {
            throw new UnauthorizedException("Invalid or expired token");
        }
        if (!TYPE_PASSWORD_RESET.equals(claims.get(CLAIM_TYPE, String.class))) {
            throw new UnauthorizedException("Invalid token type");
        }
        return new ResetClaims(claims.getSubject(), claims.get(CLAIM_CUSTOMER, String.class),
                claims.get(CLAIM_PASSWORD_FINGERPRINT, String.class));
    }
}

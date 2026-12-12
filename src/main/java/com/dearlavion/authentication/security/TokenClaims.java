package com.dearlavion.authentication.security;

import java.util.List;

/**
 * Verified token contents. {@code userId} (the {@code uid} claim) is null on tokens issued before it existed; {@code role} and
 * {@code permissions} are what the user had when the token was issued, null on older tokens. They are a snapshot: servers
 * still ask POST /auth/verify, which reads the live values.
 */
public record TokenClaims(String username, String customer, String userId, String role, List<String> permissions) {

    public TokenClaims(String username, String customer, String userId) {
        this(username, customer, userId, null, null);
    }

    public TokenClaims(String username, String customer) {
        this(username, customer, null, null, null);
    }
}

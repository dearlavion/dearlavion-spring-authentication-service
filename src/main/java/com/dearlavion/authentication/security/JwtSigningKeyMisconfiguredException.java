package com.dearlavion.authentication.security;

// Thrown at startup when app.jwt-secret-base64 is unsafe; never put the secret value in the message.
public class JwtSigningKeyMisconfiguredException extends IllegalStateException {

    public JwtSigningKeyMisconfiguredException(String reason) {
        super("app.jwt-secret-base64 (env JWT_SECRET) " + reason);
    }
}

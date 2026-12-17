package com.dearlavion.authentication.security;

// Shared test-only signing-key constants (F-01); the retired default is public in git history.
public final class JwtTestSecrets {

    public static final String RETIRED_DEFAULT_SECRET_BASE64 =
            "5B6F7D3E2A9C4B8E0A1F6D9B3E7A2C9D4F8E5B6C3A7B1D6F4C9A3E8D2B5F7A1";

    // Random value, unrelated to any production secret, decoding to 32+ bytes.
    public static final String VALID_TEST_SECRET_BASE64 =
            "dGVzdC1vbmx5LXNpZ25pbmcta2V5LWZvci11bml0LXRlc3RzLTEyMzQ1Njc4";

    private JwtTestSecrets() {
    }
}

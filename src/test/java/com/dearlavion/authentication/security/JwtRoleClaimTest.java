package com.dearlavion.authentication.security;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class JwtRoleClaimTest {

    private final JwtTokenService jwt =
            new JwtTokenService("dGVzdC1vbmx5LXNpZ25pbmcta2V5LWZvci11bml0LXRlc3RzLTEyMzQ1Njc4", 60, 60);

    @Test
    void loginTokenCarriesTheRoleAndPermissions() {
        for (String role : List.of("SUPERADMIN", "ADMIN", "USER", "STORE_MANAGER")) {
            List<String> permissions = List.of("BASIC_READ", "BASIC_UPDATE");
            TokenClaims claims = jwt.verifyToken(jwt.generateToken("sam", "acme", "id-1", role, permissions, 60));
            assertThat(claims.role()).isEqualTo(role);
            assertThat(claims.permissions()).containsExactly("BASIC_READ", "BASIC_UPDATE");
            assertThat(claims.userId()).isEqualTo("id-1");
        }
    }

    @Test
    void tokenWithoutARoleStillVerifies() {
        TokenClaims claims = jwt.verifyToken(jwt.generateToken("sam", "acme"));
        assertThat(claims.username()).isEqualTo("sam");
        assertThat(claims.role()).isNull();
        assertThat(claims.permissions()).isNull();
    }

    @Test
    void resetTokenIsStillRefusedAsALogin() {
        assertThat(jwt.verifyToken(jwt.generatePasswordResetToken("sam", "acme"))).isNull();
    }
}

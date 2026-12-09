package com.dearlavion.authentication.security;

import com.dearlavion.authentication.user.model.AccountType;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class JwtRoleClaimTest {

    private final JwtTokenService jwt =
            new JwtTokenService("dGVzdC1vbmx5LXNpZ25pbmcta2V5LWZvci11bml0LXRlc3RzLTEyMzQ1Njc4", 60, 60);

    @Test
    void loginTokenCarriesEachRole() {
        for (AccountType role : AccountType.values()) {
            TokenClaims claims = jwt.verifyToken(jwt.generateToken("sam", "acme", "id-1", role, 60));
            assertThat(claims.role()).isEqualTo(role.name());
            assertThat(claims.userId()).isEqualTo("id-1");
        }
    }

    @Test
    void tokenWithoutARoleStillVerifies() {
        TokenClaims claims = jwt.verifyToken(jwt.generateToken("sam", "acme"));
        assertThat(claims.username()).isEqualTo("sam");
        assertThat(claims.role()).isNull();
    }

    @Test
    void resetTokenIsStillRefusedAsALogin() {
        assertThat(jwt.verifyToken(jwt.generatePasswordResetToken("sam", "acme"))).isNull();
    }
}

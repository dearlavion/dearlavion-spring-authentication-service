package com.dearlavion.authentication.auth;

import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.common.exception.GlobalExceptionHandler;
import com.dearlavion.authentication.security.JwtTestSecrets;
import com.dearlavion.authentication.security.JwtTokenService;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.UserService;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.context.PropertyPlaceholderAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// F-01, AC-5: POST /auth/verify (via MockMvc + the real GlobalExceptionHandler) rejects a token signed with the retired default key.
@ExtendWith(MockitoExtension.class)
class AuthControllerVerifyLegacyKeyTest {

    @Mock
    private UserService userService;
    @Mock
    private AuthService authService;
    @Mock
    private PasswordResetService passwordResetService;
    @Mock
    private GoogleVerifierService googleVerifier;
    @Mock
    private AuthMapper authMapper;
    @Mock
    private TenantService tenants;
    @Mock
    private AccessService access;
    @Mock
    private UserRouteGuard userRouteGuard;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        JwtTokenService jwtTokenService = resolvedRunningJwtTokenService();
        AuthController controller = new AuthController(userService, authService, jwtTokenService,
                passwordResetService, googleVerifier, authMapper, tenants, access, userRouteGuard);
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @Test
    void verifyRejectsATokenSignedWithTheRetiredDefaultKey() throws Exception {
        String legacyToken = signWithRetiredDefaultKey("alice", "acme");

        mockMvc.perform(post("/auth/verify")
                        .contentType("application/json")
                        .content("{\"token\":\"" + legacyToken + "\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.valid").value(false));

        // The signature check alone was enough to reject it — the user store was never consulted.
        verifyNoInteractions(userService);
    }

    // Not an HTTP test: a sanity check that resolvedRunningJwtTokenService() actually produces a
    // working signing key, so a broken test fixture can't hide behind the rejection test above.
    @Test
    void resolvedRunningSecretSanityCheckProducesAVerifiableToken() {
        JwtTokenService jwtTokenService = resolvedRunningJwtTokenService();
        String token = jwtTokenService.generateToken("alice", "acme");

        assertThat(jwtTokenService.verifyToken(token)).isNotNull();
    }

    // Builds JwtTokenService via @Value from the Environment, the way Spring does in production,
    // instead of a bare literal, so this test notices if a usable default were ever restored.
    private static JwtTokenService resolvedRunningJwtTokenService() {
        AtomicReference<JwtTokenService> resolved = new AtomicReference<>();
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(PropertyPlaceholderAutoConfiguration.class))
                .withUserConfiguration(JwtTokenService.class)
                .withPropertyValues(
                        "app.jwt-secret-base64=" + JwtTestSecrets.VALID_TEST_SECRET_BASE64,
                        "app.jwt-expires-in-seconds=60",
                        "app.jwt-reset-expires-in-seconds=60")
                .run(context -> resolved.set(context.getBean(JwtTokenService.class)));
        return resolved.get();
    }

    private String signWithRetiredDefaultKey(String username, String customer) {
        Key legacyKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(JwtTestSecrets.RETIRED_DEFAULT_SECRET_BASE64));
        Map<String, Object> claims = new HashMap<>();
        claims.put("username", username);
        claims.put("customer", customer);
        Date now = new Date();
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(username)
                .setIssuedAt(now)
                .setExpiration(new Date(now.getTime() + 60_000))
                .signWith(legacyKey, SignatureAlgorithm.HS256)
                .compact();
    }
}

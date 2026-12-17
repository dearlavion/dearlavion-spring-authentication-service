package com.dearlavion.authentication.security;

import io.jsonwebtoken.io.Decoders;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// F-01: JwtTokenService must fail fast at construction (@Value-wired at Spring startup) on an unsafe key.
class JwtTokenServiceSigningKeyValidationTest {

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t"})
    void rejectsUnsetOrBlankSecret(String secret) {
        assertThatThrownBy(() -> new JwtTokenService(secret, 60, 60))
                .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                .hasMessageContaining("app.jwt-secret-base64")
                .hasMessageContaining("unset or blank");
    }

    @Test
    void rejectsSecretThatIsNotValidBase64() {
        assertThatThrownBy(() -> new JwtTokenService("not*valid*base64*!!", 60, 60))
                .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                .hasMessageContaining("valid base64");
    }

    @Test
    void rejectsSecretThatDecodesToFewerThan32Bytes() {
        String shortSecret = Base64.getEncoder().encodeToString("16-byte-key-only".getBytes());
        assertThat(Base64.getDecoder().decode(shortSecret)).hasSizeLessThan(32);

        assertThatThrownBy(() -> new JwtTokenService(shortSecret, 60, 60))
                .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                .hasMessageContaining("at least 32 bytes");
    }

    @Test
    void rejectsTheRetiredV1V2DefaultSecret() {
        assertThatThrownBy(() -> new JwtTokenService(JwtTestSecrets.RETIRED_DEFAULT_SECRET_BASE64, 60, 60))
                .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                .hasMessageContaining("retired v1/v2 default");
    }

    @Test
    void rejectsTheRetiredDefaultEvenWithSurroundingWhitespace() {
        String padded = "  " + JwtTestSecrets.RETIRED_DEFAULT_SECRET_BASE64 + "  ";
        assertThatThrownBy(() -> new JwtTokenService(padded, 60, 60))
                .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                .hasMessageContaining("retired v1/v2 default");
    }

    // Re-encoding the retired default's decoded bytes with standard padding changes the base64
    // text but not the key material; a text-based digest misses this, so the digest must be over
    // decoded bytes. Fails without that fix.
    @Test
    void rejectsTheRetiredDefaultReEncodedWithDifferentPadding() {
        byte[] decoded = Decoders.BASE64.decode(JwtTestSecrets.RETIRED_DEFAULT_SECRET_BASE64);
        String reEncoded = Base64.getEncoder().encodeToString(decoded);

        assertThat(reEncoded).isNotEqualTo(JwtTestSecrets.RETIRED_DEFAULT_SECRET_BASE64);
        assertThat(Decoders.BASE64.decode(reEncoded)).isEqualTo(decoded);

        assertThatThrownBy(() -> new JwtTokenService(reEncoded, 60, 60))
                .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                .hasMessageContaining("retired v1/v2 default");
    }

    // RFC 2104 zero-pads any HMAC key shorter than the block size (64 bytes for SHA-256) before
    // use, so the retired default zero-extended to 48/56/64 bytes is a different byte array but
    // the IDENTICAL HMAC key. The denylist must compare the HMAC-normalised key. Fails without it.
    @ParameterizedTest
    @ValueSource(ints = {48, 56, 64})
    void rejectsAKeyThatIsTheRetiredDefaultZeroExtendedToTheHmacBlockSize(int totalLength) {
        byte[] decoded = Decoders.BASE64.decode(JwtTestSecrets.RETIRED_DEFAULT_SECRET_BASE64);
        byte[] zeroExtended = Arrays.copyOf(decoded, totalLength);
        String encoded = Base64.getEncoder().encodeToString(zeroExtended);

        assertThatThrownBy(() -> new JwtTokenService(encoded, 60, 60))
                .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                .hasMessageContaining("retired v1/v2 default");
    }

    @Test
    void acceptsAValidSecretOfAtLeast32Bytes() {
        JwtTokenService jwt = new JwtTokenService(JwtTestSecrets.VALID_TEST_SECRET_BASE64, 60, 60);
        TokenClaims claims = jwt.verifyToken(jwt.generateToken("sam", "acme"));
        assertThat(claims.username()).isEqualTo("sam");
    }

    @Test
    void doesNotLeakTheConfiguredSecretInTheErrorMessage() {
        String shortSecret = Base64.getEncoder().encodeToString("too-short".getBytes());
        assertThatThrownBy(() -> new JwtTokenService(shortSecret, 60, 60))
                .hasMessageNotContaining(shortSecret)
                .hasMessageNotContaining("too-short");
    }
}

package com.dearlavion.authentication.security;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.context.PropertyPlaceholderAutoConfiguration;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

// F-01, AC-2/AC-3: registers the real JwtTokenService with @Value wired via
// PropertyPlaceholderAutoConfiguration, so bean construction fails exactly as it would in production.
class JwtSigningKeyStartupFailureTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(PropertyPlaceholderAutoConfiguration.class))
            .withUserConfiguration(JwtTokenService.class)
            .withPropertyValues(
                    "app.jwt-expires-in-seconds=60",
                    "app.jwt-reset-expires-in-seconds=60");

    @Test
    void startupFailsWhenSecretIsBlank() {
        // Mirrors what the packaged application.yml's ${JWT_SECRET:} resolves to when the
        // environment variable is unset (proven separately below).
        contextRunner.withPropertyValues("app.jwt-secret-base64=").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context).getFailure().hasRootCauseInstanceOf(JwtSigningKeyMisconfiguredException.class);
        });
    }

    @Test
    void startupFailsWhenSecretPropertyIsMissingEntirelyDueToUnresolvedPlaceholder() {
        // Without any value, @Value("${app.jwt-secret-base64}") fails placeholder resolution
        // before JwtTokenService's constructor runs at all — a different failure from the
        // fix's own validation, so assert the root cause explicitly rather than just "it failed".
        contextRunner.run(context -> {
            assertThat(context).hasFailed();
            assertThat(context).getFailure().getRootCause().isInstanceOf(IllegalArgumentException.class);
        });
    }

    @Test
    void startupFailsWhenSecretDecodesToFewerThan32Bytes() {
        contextRunner.withPropertyValues("app.jwt-secret-base64=c2hvcnQ=").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context).getFailure().getRootCause()
                    .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                    .hasMessageContaining("at least 32 bytes");
        });
    }

    @Test
    void startupFailsWhenSecretIsTheRetiredV1V2Default() {
        contextRunner.withPropertyValues("app.jwt-secret-base64=" + JwtTestSecrets.RETIRED_DEFAULT_SECRET_BASE64)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context).getFailure().getRootCause()
                            .isInstanceOf(JwtSigningKeyMisconfiguredException.class)
                            .hasMessageContaining("retired v1/v2 default");
                });
    }

    @Test
    void startupSucceedsWithAValidSecret() {
        contextRunner.withPropertyValues("app.jwt-secret-base64=" + JwtTestSecrets.VALID_TEST_SECRET_BASE64)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(JwtTokenService.class);
                });
    }

    // AC-1 as an executable test: proves the packaged application.yml carries no secret value for
    // app.jwt-secret-base64 (not that a real local boot has no secret — .env can still supply one).
    @Test
    void packagedApplicationYamlCarriesNoSecretValueForTheSigningKey() throws IOException {
        StandardEnvironment env = new StandardEnvironment();
        // Isolate from the host machine: a locally exported JWT_SECRET must not change this result.
        env.getPropertySources().remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        env.getPropertySources().remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME);

        List<PropertySource<?>> loaded = new YamlPropertySourceLoader()
                .load("application.yml", new ClassPathResource("application.yml"));
        loaded.forEach(ps -> env.getPropertySources().addLast(ps));

        assertThat(env.getProperty("app.jwt-secret-base64")).isNullOrEmpty();
    }
}

package net.hugmesh.userbff.config;

import static net.hugmesh.userbff.config.RestampTargetEnvironmentPostProcessor.ISSUERS_PROPERTY;
import static net.hugmesh.userbff.config.RestampTargetEnvironmentPostProcessor.ISSUER_URI_PROPERTY;
import static net.hugmesh.userbff.config.RestampTargetEnvironmentPostProcessor.SOURCE_NAME;
import static net.hugmesh.userbff.config.RestampTargetEnvironmentPostProcessor.TARGET_PROPERTY;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.InputStream;
import java.net.URL;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import org.junit.jupiter.api.Test;
import org.springframework.boot.logging.DeferredLogs;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;

/**
 * The post-processor that arms the cut-over re-stamp (hugmesh-generator#344). No database
 * URL is set here, so {@link RestampDataGuard} allows and only the configuration decides.
 */
class RestampTargetEnvironmentPostProcessorTest {

    private static final String ISSUER = "https://id.acme.test";

    private static RestampTargetEnvironmentPostProcessor processor() {
        return new RestampTargetEnvironmentPostProcessor(new DeferredLogs());
    }

    private static StandardEnvironment envWith(final Map<String, Object> properties) {
        StandardEnvironment env = new StandardEnvironment();
        env.getPropertySources().addLast(new MapPropertySource("config", properties));
        return env;
    }

    @Test
    void oneBrandPublishesTheTargetAtTheLowestPrecedence() {
        StandardEnvironment env = envWith(Map.of(
                ISSUER_URI_PROPERTY, ISSUER,
                ISSUERS_PROPERTY, ISSUER + "=acme"));
        processor().postProcessEnvironment(env, null);
        assertThat(env.getProperty(TARGET_PROPERTY)).isEqualTo("acme");
        List<PropertySource<?>> sources = env.getPropertySources().stream().toList();
        assertThat(sources.get(sources.size() - 1).getName()).isEqualTo(SOURCE_NAME);
    }

    @Test
    void anExplicitTargetWinsAndNothingIsAdded() {
        StandardEnvironment env = envWith(Map.of(
                ISSUER_URI_PROPERTY, ISSUER,
                ISSUERS_PROPERTY, ISSUER + "=acme",
                TARGET_PROPERTY, "globex"));
        processor().postProcessEnvironment(env, null);
        assertThat(env.getProperty(TARGET_PROPERTY)).isEqualTo("globex");
        assertThat(env.getPropertySources().contains(SOURCE_NAME)).isFalse();
    }

    @Test
    void aBlankExplicitTargetIsOutranked() {
        StandardEnvironment env = envWith(Map.of(
                ISSUER_URI_PROPERTY, ISSUER,
                ISSUERS_PROPERTY, ISSUER + "=acme",
                TARGET_PROPERTY, ""));
        processor().postProcessEnvironment(env, null);
        assertThat(env.getProperty(TARGET_PROPERTY)).isEqualTo("acme");
    }

    @Test
    void unsetIssuersPublishesNothing() {
        StandardEnvironment env = envWith(Map.of(ISSUER_URI_PROPERTY, ISSUER));
        processor().postProcessEnvironment(env, null);
        assertThat(env.getProperty(TARGET_PROPERTY)).isNull();
        assertThat(env.getPropertySources().contains(SOURCE_NAME)).isFalse();
    }

    @Test
    void twoBrandsPublishNothing() {
        StandardEnvironment env = envWith(Map.of(
                ISSUER_URI_PROPERTY, ISSUER,
                ISSUERS_PROPERTY, ISSUER + "=acme,https://id.globex.test=globex"));
        processor().postProcessEnvironment(env, null);
        assertThat(env.getProperty(TARGET_PROPERTY)).isNull();
    }

    @Test
    void itIsRegisteredWhereSpringBootLoadsEnvironmentPostProcessors() throws Exception {
        // Registered under any other key (or in a *.imports file) it compiles, ships and
        // never runs, and an un-armed changeset looks exactly like an inert one.
        boolean found = false;
        for (URL url : Collections.list(getClass().getClassLoader()
                .getResources("META-INF/spring.factories"))) {
            Properties p = new Properties();
            try (InputStream in = url.openStream()) {
                p.load(in);
            }
            String value = p.getProperty("org.springframework.boot.EnvironmentPostProcessor", "");
            for (String name : value.split(",")) {
                if (name.trim().equals(RestampTargetEnvironmentPostProcessor.class.getName())) {
                    found = true;
                }
            }
        }
        assertThat(found).isTrue();
    }
}

package net.hugmesh.userbff.config;

import java.util.Map;

import org.apache.commons.logging.Log;
import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.logging.DeferredLogFactory;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import net.hugmesh.commons.security.DomainRegistry;

/**
 * Publishes the Liquibase parameter that arms the multi-brand cut-over re-stamp
 * ({@code 024-restamp-default-domain.xml}, hugmesh-generator#344) from the brand the
 * service is launched on, so the operator's only cut-over step is setting
 * APP_TENANCY_ISSUERS. Ported from hugmesh-wiki-bff-api's post-processor of the same name.
 *
 * <ul>
 *   <li>An explicit, non-blank value always wins and this contributes nothing.</li>
 *   <li>Nothing is published unless {@link RestampLaunchDomain} says the configuration
 *       arms AND {@link RestampDataGuard} finds no rows in a third domain.</li>
 *   <li>The derived value is added LAST (lowest precedence), except over a present but
 *       blank explicit value (an unset templated env entry), which it must outrank.</li>
 * </ul>
 *
 * <p>Registered in {@code META-INF/spring.factories} under
 * {@code org.springframework.boot.EnvironmentPostProcessor}; registered any other way it
 * silently never runs, which {@code RestampPostProcessorRegistrationTest} guards.
 */
public class RestampTargetEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

    public static final String TARGET_PROPERTY = "spring.liquibase.parameters.user.restamp.target.domain";
    static final String ISSUERS_PROPERTY = "app.tenancy.issuers";
    static final String ISSUER_URI_PROPERTY = "spring.security.oauth2.resourceserver.jwt.issuer-uri";
    static final String LIQUIBASE_URL_PROPERTY = "spring.liquibase.url";
    static final String LIQUIBASE_USER_PROPERTY = "spring.liquibase.user";
    static final String LIQUIBASE_PASSWORD_PROPERTY = "spring.liquibase.password";
    static final String SOURCE_NAME = "userbffDerivedRestampTarget";
    private static final String TAG = "user-bff 024: ";

    private final Log log;

    public RestampTargetEnvironmentPostProcessor(final DeferredLogFactory logFactory) {
        this.log = logFactory.getLog(RestampTargetEnvironmentPostProcessor.class);
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public void postProcessEnvironment(
            final ConfigurableEnvironment environment, final SpringApplication application) {
        RestampLaunchDomain.Resolution resolution = RestampLaunchDomain.resolve(
                environment.getProperty(ISSUER_URI_PROPERTY),
                environment.getProperty(ISSUERS_PROPERTY));
        String explicit = environment.getProperty(TARGET_PROPERTY);
        if (explicit != null && !explicit.isBlank()) {
            log.info(TAG + "re-stamp target explicitly set to '" + explicit
                    + "'; the derived launch domain is '" + resolution.domain() + "' ("
                    + resolution.source() + "). The explicit value wins.");
            return;
        }
        if (!resolution.armsRestamp()) {
            log.info(TAG + "launch domain resolves to '" + resolution.domain() + "' ("
                    + resolution.source() + ") and the cut-over re-stamp is NOT armed: "
                    + resolution.reason() + ". If the re-stamp has already run on this"
                    + " database, Liquibase validation refuses this startup; set"
                    + " SPRING_LIQUIBASE_PARAMETERS_USER_RESTAMP_TARGET_DOMAIN to the brand it used.");
            return;
        }
        RestampDataGuard.Verdict verdict = RestampDataGuard.check(
                environment.getProperty(LIQUIBASE_URL_PROPERTY),
                environment.getProperty(LIQUIBASE_USER_PROPERTY),
                environment.getProperty(LIQUIBASE_PASSWORD_PROPERTY),
                resolution.domain());
        if (verdict.refuse()) {
            log.warn(TAG + "launch domain resolves to '" + resolution.domain()
                    + "' but the cut-over re-stamp is NOT armed: " + verdict.reason() + ".");
            return;
        }
        MapPropertySource derived = new MapPropertySource(
                SOURCE_NAME, Map.of(TARGET_PROPERTY, resolution.domain()));
        if (explicit != null) {
            environment.getPropertySources().addFirst(derived);
        } else {
            environment.getPropertySources().addLast(derived);
        }
        log.info(TAG + "launch domain derived as '" + resolution.domain() + "' ("
                + resolution.source() + "): " + resolution.reason() + ". Arming the cut-over"
                + " re-stamp: every domain='" + DomainRegistry.DEFAULT_DOMAIN + "' row in "
                + RestampDataGuard.TABLES + " moves to '" + resolution.domain()
                + "' before this application serves. Pin"
                + " SPRING_LIQUIBASE_PARAMETERS_USER_RESTAMP_TARGET_DOMAIN=" + resolution.domain()
                + " after this boot succeeds.");
    }
}

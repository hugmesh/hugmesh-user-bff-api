package net.hugmesh.userbff.appearance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Map;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/** The member read of their domain's look default (hugmesh-generator#1582). */
class AppearanceDefaultsControllerTest {

    private final AdminBffInternalClient admin = mock(AdminBffInternalClient.class);
    private final PrincipalDomain principal = mock(PrincipalDomain.class);
    private final AppearanceDefaultsController controller = new AppearanceDefaultsController(admin, principal);
    private final Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject("m1").build();

    @Test
    void the_domain_comes_from_the_token_and_the_admin_default_is_passed_through() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(admin.appearanceDefault("matrix", "brandx")).thenReturn(Mono.just(Map.of("theme", "mono")));
        StepVerifier.create(controller.defaults("matrix", jwt))
                .assertNext(m -> assertThat(m).containsEntry("theme", "mono")).verifyComplete();
    }

    @Test
    void an_unreadable_default_is_served_as_none_never_an_error() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(admin.appearanceDefault("mastodon", "brandx")).thenReturn(Mono.error(new IllegalStateException("down")));
        StepVerifier.create(controller.defaults("mastodon", jwt))
                .assertNext(m -> assertThat(m).isEmpty()).verifyComplete();
    }

    @Test
    void a_superadmin_scope_has_no_domain_default() {
        when(principal.forScope(jwt)).thenReturn("__superadmin");
        StepVerifier.create(controller.defaults("matrix", jwt))
                .assertNext(m -> assertThat(m).isEmpty()).verifyComplete();
        verify(admin, never()).appearanceDefault(anyString(), anyString());
    }

    @Test
    void an_unknown_remote_is_not_found() {
        StepVerifier.create(controller.defaults("wiki", jwt))
                .expectErrorSatisfies(e -> assertThat(((ApiException) e).status().value()).isEqualTo(404))
                .verify();
    }
}

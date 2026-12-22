package net.hugmesh.userbff.appearance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.AdminBffInternalClient.ThemeResolution;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class ThemePolicyGuardTest {

    private static final List<SimpleGrantedAuthority> AUTH = List.of(
            new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority("ROLE_ADMIN"),
            new SimpleGrantedAuthority("SCOPE_openid"));

    private final AdminBffInternalClient admin = mock(AdminBffInternalClient.class);
    private final PrincipalDomain principal = mock(PrincipalDomain.class);
    private final ThemePolicyGuard guard = new ThemePolicyGuard(admin, principal);
    private final Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject("m1").build();

    @Test
    void roles_are_role_tokens_most_privileged_first_and_other_authorities_are_ignored() {
        assertThat(ThemePolicyGuard.rolesOf(AUTH)).containsExactly("ADMIN", "USER");
        assertThat(ThemePolicyGuard.rolesOf(List.of(new SimpleGrantedAuthority("ROLE_ZED"),
                new SimpleGrantedAuthority("ROLE_USER")))).containsExactly("USER", "ZED");
    }

    @Test
    void a_superadmin_or_an_unresolved_issuer_has_no_domain_policy() {
        when(principal.forScope(jwt)).thenReturn(null, "__deny__", "brandx");
        assertThat(guard.domainOf(jwt)).isEmpty();
        assertThat(guard.domainOf(jwt)).isEmpty();
        assertThat(guard.domainOf(jwt)).isEqualTo("brandx");
    }

    @Test
    void the_domain_and_roles_sent_come_from_the_jwt_never_the_request() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(admin.themePolicy(eq("brandx"), eq(List.of("ADMIN", "USER")), eq("m1"), eq("pride"), anyString()))
                .thenReturn(Mono.just(new ThemeResolution("pride", false, "own", true, List.of())));
        StepVerifier.create(guard.require(jwt, AUTH, "pride")).verifyComplete();
    }

    @Test
    void a_forced_theme_refuses_every_other_pick_and_says_which_is_required() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(admin.themePolicy(anyString(), any(), any(), any(), anyString()))
                .thenReturn(Mono.just(new ThemeResolution("calm", true, "domain", false, List.of("calm"))));
        StepVerifier.create(guard.require(jwt, AUTH, "pride"))
                .expectErrorSatisfies(e -> assertThat(e).isInstanceOf(ApiException.class)
                        .hasMessageContaining("requires the calm theme")).verify();
        StepVerifier.create(guard.require(jwt, AUTH, "calm")).verifyComplete();
    }

    @Test
    void an_allowed_set_is_enforced_and_unrestricted_means_anything() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(admin.themePolicy(anyString(), any(), any(), any(), anyString()))
                .thenReturn(Mono.just(new ThemeResolution("a", false, "domain", false, List.of("a", "b"))));
        StepVerifier.create(guard.require(jwt, AUTH, "b")).verifyComplete();
        StepVerifier.create(guard.require(jwt, AUTH, "c"))
                .expectErrorSatisfies(e -> assertThat(e).hasMessageContaining("not allowed")).verify();
    }

    @Test
    void when_the_policy_cannot_be_read_the_save_is_refused_not_waved_through() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(admin.themePolicy(anyString(), any(), any(), any(), anyString()))
                .thenReturn(Mono.error(new IllegalStateException("down")));
        StepVerifier.create(guard.require(jwt, AUTH, "pride"))
                .expectErrorSatisfies(e -> assertThat(e).isInstanceOf(ApiException.class)).verify();
    }
}

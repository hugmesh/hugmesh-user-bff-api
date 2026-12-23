package net.hugmesh.userbff.appearance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import net.hugmesh.userbff.auth.AdminBffInternalClient.ThemeResolution;
import net.hugmesh.userbff.prefstore.UserPreferencesService;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class AppearanceOptionsControllerTest {

    private final ThemePolicyGuard guard = mock(ThemePolicyGuard.class);
    private final UserPreferencesService prefs = mock(UserPreferencesService.class);
    private final PrincipalDomain principal = mock(PrincipalDomain.class);
    private final AppearanceOptionsController controller = new AppearanceOptionsController(guard, prefs, principal);
    private final Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject("m1").build();
    private final TestingAuthenticationToken auth = new TestingAuthenticationToken("m1", "x", "ROLE_USER");
    private final ThemeResolution answer = new ThemeResolution("pride", false, "own", true, List.of());

    @Test
    void the_members_saved_pick_is_passed_so_the_answer_is_the_effective_theme() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(prefs.get("m1", "brandx")).thenReturn(Mono.just(Map.of(UserPreferencesService.UNIVERSAL_THEME, "pride")));
        when(guard.resolve(any(), any(), eq("pride"))).thenReturn(Mono.just(answer));
        StepVerifier.create(controller.options(jwt, auth)).expectNext(answer).verifyComplete();
        verify(guard).resolve(any(), any(), eq("pride"));
    }

    @Test
    void with_no_saved_pick_the_policy_alone_decides() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(prefs.get("m1", "brandx")).thenReturn(Mono.just(Map.of()));
        when(guard.resolve(any(), any(), eq((String) null))).thenReturn(Mono.just(answer));
        StepVerifier.create(controller.options(jwt, auth)).assertNext(r -> assertThat(r.source()).isEqualTo("own")).verifyComplete();
    }

    @Test
    void a_blank_saved_value_counts_as_no_pick() {
        when(principal.forScope(jwt)).thenReturn("brandx");
        when(prefs.get("m1", "brandx")).thenReturn(Mono.just(Map.of(UserPreferencesService.UNIVERSAL_THEME, "  ")));
        when(guard.resolve(any(), any(), eq((String) null))).thenReturn(Mono.just(answer));
        StepVerifier.create(controller.options(jwt, auth)).expectNext(answer).verifyComplete();
    }
}

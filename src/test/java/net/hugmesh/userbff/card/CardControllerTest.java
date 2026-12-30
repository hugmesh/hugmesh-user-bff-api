package net.hugmesh.userbff.card;

import static org.mockito.Mockito.when;

import net.hugmesh.userbff.profile.UserProfile;
import net.hugmesh.userbff.profile.UserProfileRepository;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import org.mockito.Mockito;

/** What a stranger at {@code <name>.<domain>} may see, and that nothing leaks or runs. */
class CardControllerTest {

    private final UserProfileRepository repo = Mockito.mock(UserProfileRepository.class);
    private final WebTestClient client = WebTestClient.bindToController(new CardController(repo)).build();

    private static UserProfile profile(String vis, String display) {
        return new UserProfile("sub-1", "secret-gender", "she/her", "Europe/Berlin", display, vis, true, "magus", null, null);
    }

    private WebTestClient clientWithPrefs(java.util.Map<String, String> prefs) {
        var service = Mockito.mock(net.hugmesh.userbff.prefstore.UserPreferencesService.class);
        when(service.get("sub-1", null)).thenReturn(Mono.just(prefs));
        return WebTestClient.bindToController(new CardController(repo, service)).build();
    }

    private String pageWith(java.util.Map<String, String> prefs) {
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile("public", "Magus")));
        return clientWithPrefs(prefs).get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "magus.example.org")
                .exchange().expectStatus().isOk().expectBody(String.class).returnResult().getResponseBody();
    }

    @Test
    void theCardUsesTheOwnersCardThemeColours() {
        // ocean is #1976d2 / #0097a7 in the catalogue
        org.assertj.core.api.Assertions.assertThat(pageWith(java.util.Map.of("card.theme", "ocean")))
                .contains("--ac:#1976d2", "--ac2:#0097a7").doesNotContain("class=\"lt\"");
    }

    @Test
    void withNoCardThemeItFollowsTheMembersOwnTheme() {
        org.assertj.core.api.Assertions.assertThat(pageWith(java.util.Map.of("appearance.theme", "forest")))
                .contains("--ac:#2e7d32");
    }

    @Test
    void theCardThemeWinsOverTheOwnTheme() {
        org.assertj.core.api.Assertions.assertThat(pageWith(java.util.Map.of("card.theme", "ocean", "appearance.theme", "forest")))
                .contains("--ac:#1976d2").doesNotContain("--ac:#2e7d32");
    }

    @Test
    void aLightThemeForcesTheLightRamp() {
        org.assertj.core.api.Assertions.assertThat(pageWith(java.util.Map.of("card.theme", "light"))).contains("<html lang=\"en\" class=\"lt\">");
    }

    @Test
    void anUnknownThemeGivesTheDefaultLookAndNeverEchoesTheValue() {
        String page = pageWith(java.util.Map.of("card.theme", "no-such-theme\"><script>"));
        org.assertj.core.api.Assertions.assertThat(page).contains("--ac:#7c4dff").doesNotContain("no-such-theme").doesNotContain("<script");
    }

    @Test
    void cardPageIsStyledInTheSharedThemeAndStaysInlineOnly() {
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile("public", "Magus")));
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "magus.example.org").exchange()
                .expectStatus().isOk()
                .expectHeader().value("Content-Security-Policy", v -> org.assertj.core.api.Assertions.assertThat(v).contains("default-src 'none'"))
                .expectBody(String.class).value(b -> org.assertj.core.api.Assertions.assertThat(b)
                        .contains("class=\"card\"", "--ac:#7c4dff", "prefers-color-scheme:light", "prefers-reduced-motion", ">M</div>")
                        .doesNotContain("<script", "<link"));
    }

    @Test
    void publicCardShowsOnlyNamePronounsAndZone() {
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile("public", "Magus")));
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "magus.example.org").exchange()
                .expectStatus().isOk().expectHeader().exists("Content-Security-Policy")
                .expectBody(String.class).value(b -> {
                    org.assertj.core.api.Assertions.assertThat(b).contains("Magus", "she/her", "Europe/Berlin")
                            .doesNotContain("secret-gender", "sub-1");
                });
    }

    @Test
    void meshOnlyCardShowsNoDetailsToAStrangerAndLinksToSignIn() {
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile("internal", "Magus")));
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "magus.example.org")
                .header("X-Forwarded-Proto", "https").exchange().expectStatus().isOk()
                .expectBody(String.class).value(b -> org.assertj.core.api.Assertions.assertThat(b)
                        .contains("members only", "https://example.org/bff/user/card/magus")
                        .doesNotContain("she/her", "Europe/Berlin"));
    }

    @Test
    void theVisitorsHostInTheRequestUriIsUsedWhenTheForwardedHeaderWasConsumed() {
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile("public", "Magus")));
        client.get().uri("http://magus.example.org/bff/user/card/by-host").header("Host", "gateway.internal:8080")
                .exchange().expectStatus().isOk();
    }

    @Test
    void unknownNameAndApexAreBothTheSamePlain404() {
        when(repo.findByVanityLabel("ghost")).thenReturn(Mono.empty());
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "ghost.example.org").exchange().expectStatus().isNotFound();
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "example.org").exchange().expectStatus().isNotFound();
    }

    @Test
    void markupInANameIsEscaped() {
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile("public", "<script>alert(1)</script>")));
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "magus.example.org").exchange()
                .expectBody(String.class).value(b -> org.assertj.core.api.Assertions.assertThat(b)
                        .doesNotContain("<script>").contains("&lt;script&gt;"));
    }

    @Test
    void aMemberSeesAMeshOnlyCard() {
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile("internal", "Magus")));
        client.get().uri("/bff/user/card/magus").exchange().expectStatus().isOk()
                .expectBody(String.class).value(b -> org.assertj.core.api.Assertions.assertThat(b).contains("Magus", "Europe/Berlin"));
    }
}

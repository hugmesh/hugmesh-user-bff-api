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

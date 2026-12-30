package net.hugmesh.userbff.card;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import net.hugmesh.userbff.profile.UserProfile;
import net.hugmesh.userbff.profile.UserProfileRepository;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

class CardPageControllerTest {

    private final CardPageStore store = mock(CardPageStore.class);
    private final CardPageController controller = new CardPageController(store);
    private final Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject("sub-1").build();

    @Test
    void choosingStoresTheCardForTheCaller() {
        when(store.put("sub-1", "my-card", "<p>hi</p>")).thenReturn(Mono.empty());
        assertThat(controller.choose(jwt, new CardPageController.Choice("my-card", "<p>hi</p>")).block().slug())
                .isEqualTo("my-card");
        verify(store).put("sub-1", "my-card", "<p>hi</p>");
    }

    @Test
    void refusesActiveContentAndBadInput() {
        for (String bad : new String[] {"<script>x()</script>", "<IFRAME src=x>", "<a href=\"javascript:x()\">a</a>",
                "<p onclick=\"x()\">a</p>", "<form action=x>", "", "   "}) {
            assertThatThrownBy(() -> controller.choose(jwt, new CardPageController.Choice("c", bad)).block())
                    .as(bad).isNotNull();
        }
        assertThatThrownBy(() -> controller.choose(jwt, new CardPageController.Choice("../x", "<p>a</p>")).block()).isNotNull();
        assertThatThrownBy(() -> controller.choose(jwt, new CardPageController.Choice("c", "a".repeat(CardPageController.MAX_HTML + 1))).block()).isNotNull();
        verify(store, never()).put(anyString(), anyString(), anyString());
    }

    @Test
    void currentIsNullWhenNothingIsChosenAndClearingDeletes() {
        when(store.find("sub-1")).thenReturn(Mono.empty());
        assertThat(controller.current(jwt).block().slug()).isNull();
        when(store.delete("sub-1")).thenReturn(Mono.just(1L));
        controller.clear(jwt).block();
        verify(store).delete("sub-1");
    }

    @Test
    void theAddressServesTheChosenCardUnderAScriptlessSandbox() {
        UserProfileRepository repo = Mockito.mock(UserProfileRepository.class);
        UserProfile profile = new UserProfile("sub-1", null, "she/her", "Europe/Berlin", "Magus", "public", true, "magus", null, null);
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile));
        when(store.find("sub-1")).thenReturn(Mono.just(new CardPageStore.Page("my-card", "<h2>Hello card</h2>")));
        WebTestClient client = WebTestClient.bindToController(new CardController(repo, null, store)).build();
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "magus.example.org").exchange()
                .expectStatus().isOk()
                .expectHeader().value("Content-Security-Policy", v -> assertThat(v).contains("default-src 'none'", "sandbox")
                        .doesNotContain("script-src"))
                .expectBody(String.class).value(b -> assertThat(b).contains("Hello card").doesNotContain("she/her"));
    }

    @Test
    void withNoChosenCardTheAddressShowsTheProfileCard() {
        UserProfileRepository repo = Mockito.mock(UserProfileRepository.class);
        UserProfile profile = new UserProfile("sub-1", null, "she/her", "Europe/Berlin", "Magus", "public", true, "magus", null, null);
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile));
        when(store.find("sub-1")).thenReturn(Mono.empty());
        WebTestClient client = WebTestClient.bindToController(new CardController(repo, null, store)).build();
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "magus.example.org").exchange()
                .expectStatus().isOk().expectBody(String.class).value(b -> assertThat(b).contains("she/her", "Magus"));
    }

    @Test
    void aMembersOnlyCardNeverShowsTheChosenCardToAVisitor() {
        UserProfileRepository repo = Mockito.mock(UserProfileRepository.class);
        UserProfile profile = new UserProfile("sub-1", null, "she/her", "Europe/Berlin", "Magus", "internal", true, "magus", null, null);
        when(repo.findByVanityLabel("magus")).thenReturn(Mono.just(profile));
        WebTestClient client = WebTestClient.bindToController(new CardController(repo, null, store)).build();
        client.get().uri("/bff/user/card/by-host").header("X-Forwarded-Host", "magus.example.org").exchange()
                .expectBody(String.class).value(b -> assertThat(b).contains("members only").doesNotContain("Hello card"));
        verify(store, never()).find(anyString());
    }
}

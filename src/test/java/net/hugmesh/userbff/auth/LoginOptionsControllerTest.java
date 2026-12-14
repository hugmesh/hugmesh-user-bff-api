package net.hugmesh.userbff.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;

import net.hugmesh.authcore.casdoor.BffCustodyCipher;
import net.hugmesh.userbff.profile.CasdoorUserClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.CacheControl;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * {@link LoginOptionsController} (hugmesh-user-bff-api#87): {@code GET /bff/login-options}
 * answers the providers {@code /bff/oauth/providers} offers on the same host, as
 * {@code {"id": ...}} objects, and says registration is possible only when a provider is
 * listed and the invite leg can create the Casdoor account. Nothing configured is an empty
 * answer, never an error.
 */
class LoginOptionsControllerTest {

    static final String HOST = "mesh.example";

    CasdoorUserClient casdoorUsers;
    OAuthStateCodec codec;

    @BeforeEach
    void mocks() {
        casdoorUsers = mock(CasdoorUserClient.class);
        when(casdoorUsers.enabled()).thenReturn(true);
        codec = new OAuthStateCodec(new BffCustodyCipher(OAuthPiecesTest.KEY), Clock.systemUTC());
    }

    WebTestClient client(boolean enabled, String domains, OAuthStateCodec stateCodec) {
        LoginOptionsController c = new LoginOptionsController(
                OAuthPiecesTest.settings(enabled, domains), stateCodec, casdoorUsers);
        return WebTestClient.bindToController(c).configureClient()
                .baseUrl("https://" + HOST).build();
    }

    @Test
    void listsTheHostsProviders_inProviderOrder_withRegistration() {
        client(true, HOST + "=password,discord,google", codec).get().uri("/bff/login-options")
                .exchange().expectStatus().isOk()
                .expectHeader().cacheControl(
                        CacheControl.maxAge(LoginOptionsController.MAX_AGE).cachePublic())
                .expectBody()
                .jsonPath("$.providers.length()").isEqualTo(2)
                .jsonPath("$.providers[0].id").isEqualTo("google")
                .jsonPath("$.providers[1].id").isEqualTo("discord")
                .jsonPath("$.registration").isEqualTo(true);
    }

    @Test
    void followsTheDomainList_likeOauthProviders() {
        client(true, HOST + "=password,discord", codec).get().uri("/bff/login-options")
                .exchange().expectBody()
                .jsonPath("$.providers.length()").isEqualTo(1)
                .jsonPath("$.providers[0].id").isEqualTo("discord");
        // a host that matches no listed domain offers nothing
        client(true, "other.example=google", codec).get().uri("/bff/login-options")
                .exchange().expectBody()
                .jsonPath("$.providers.length()").isEqualTo(0)
                .jsonPath("$.registration").isEqualTo(false);
    }

    @Test
    void dark_orPasswordOnly_isAnEmptyAnswer_notAnError() {
        client(false, HOST + "=password,google", codec).get().uri("/bff/login-options")
                .exchange().expectStatus().isOk().expectBody()
                .jsonPath("$.providers.length()").isEqualTo(0)
                .jsonPath("$.registration").isEqualTo(false);
        client(true, HOST + "=password", codec).get().uri("/bff/login-options")
                .exchange().expectStatus().isOk().expectBody()
                .jsonPath("$.providers.length()").isEqualTo(0)
                .jsonPath("$.registration").isEqualTo(false);
    }

    @Test
    void noCustodyKey_offersNothing_becauseStartCouldNotSealItsState() {
        OAuthStateCodec unsealable = new OAuthStateCodec(new BffCustodyCipher(""), Clock.systemUTC());
        client(true, HOST + "=password,google", unsealable).get().uri("/bff/login-options")
                .exchange().expectBody()
                .jsonPath("$.providers.length()").isEqualTo(0)
                .jsonPath("$.registration").isEqualTo(false);
    }

    @Test
    void registration_isFalse_whenTheInviteLegCannotCreateTheAccount() {
        when(casdoorUsers.enabled()).thenReturn(false);
        client(true, HOST + "=password,google", codec).get().uri("/bff/login-options")
                .exchange().expectBody()
                .jsonPath("$.providers[0].id").isEqualTo("google")
                .jsonPath("$.registration").isEqualTo(false);
    }

    @Test
    void neverCarriesAClientIdOrSecret() {
        String body = new String(client(true, HOST + "=password,google,discord", codec).get()
                .uri("/bff/login-options").exchange().expectBody().returnResult().getResponseBody());
        assertThat(body)
                .doesNotContain("g-id").doesNotContain("g-secret")
                .doesNotContain("d-id").doesNotContain("d-secret");
    }
}

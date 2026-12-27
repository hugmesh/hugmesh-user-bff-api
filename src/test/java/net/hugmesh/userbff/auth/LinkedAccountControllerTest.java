package net.hugmesh.userbff.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.util.List;
import java.util.Map;

import net.hugmesh.authcore.casdoor.BffCustodyCipher;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.profile.CasdoorUserClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.oauth2.jwt.Jwt;
import reactor.core.publisher.Mono;

/**
 * {@link LinkedAccountController} (hugmesh-generator#1669 slice 1): a member turns Google or Discord off for their
 * own account, and turning off the LAST way to sign in is refused until they set a password. What it pins: one
 * Casdoor read decides; a password or another provider that THIS host offers keeps the account reachable; a failed
 * read refuses; nothing linked is a no-op; the list says which methods can be turned off.
 */
class LinkedAccountControllerTest {

    static final String HOST = "mesh.example";

    CasdoorUserClient casdoor;
    LinkedAccountController controller;

    @BeforeEach
    void setUp() {
        casdoor = mock(CasdoorUserClient.class);
        OAuthSettings settings = OAuthPiecesTest.settings(true, HOST + "=password,google,discord");
        OAuthStateCodec codec = new OAuthStateCodec(new BffCustodyCipher(OAuthPiecesTest.KEY), Clock.systemUTC());
        OAuthController oauth = new OAuthController(settings, codec, mock(OAuthIdentityClient.class),
                mock(CasdoorLoginClient.class), mock(OidcLoginCompletionService.class),
                mock(AdminBffInternalClient.class), casdoor, "app-user-bff",
                "https://hugmesh.net/login/callback", true);
        controller = new LinkedAccountController(settings, oauth, casdoor);
    }

    static Jwt alice() {
        return Jwt.withTokenValue("t").header("alg", "none").subject("sub-alice")
                .claim("preferred_username", "alice").build();
    }

    static MockServerWebExchange on(String host) {
        return MockServerWebExchange.from(MockServerHttpRequest.get("https://" + host + "/bff/user/linked-accounts"));
    }

    void state(boolean password, String google, String discord) {
        when(casdoor.signInState("alice", LinkedAccountController.LINK_FIELDS)).thenReturn(Mono.just(
                new CasdoorUserClient.SignInState(password, Map.of("google", google, "custom", discord))));
        when(casdoor.unlinkUser(anyString(), anyString())).thenReturn(Mono.empty());
    }

    @Test
    void withAPassword_aProviderTurnsOff() {
        state(true, "g-1", "");
        Map<String, Object> out = controller.unlink("google", alice(), on(HOST)).block();
        assertThat(out).containsEntry("provider", "google").containsEntry("linked", false);
        verify(casdoor).unlinkUser("alice", "google");
    }

    @Test
    void theLastWayToSignIn_isRefused_andNothingIsWritten() {
        state(false, "g-1", "");
        assertThatThrownBy(() -> controller.unlink("google", alice(), on(HOST)).block())
                .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.status().value()).isEqualTo(409));
        verify(casdoor, never()).unlinkUser(anyString(), anyString());
    }

    @Test
    void anotherLinkedProvider_keepsTheAccountReachable() {
        state(false, "g-1", "d-7");
        controller.unlink("discord", alice(), on(HOST)).block();
        verify(casdoor).unlinkUser("alice", "custom");
    }

    @Test
    void aProviderThisHostDoesNotOffer_isNoWayIn() {
        // Discord is linked, but this host only offers Google: Discord cannot sign anyone in here.
        state(false, "g-1", "d-7");
        OAuthSettings googleOnly = OAuthPiecesTest.settings(true, HOST + "=password,google");
        LinkedAccountController c = new LinkedAccountController(googleOnly, null, casdoor);
        assertThatThrownBy(() -> c.unlink("google", alice(), on(HOST)).block()).isInstanceOf(ApiException.class);
        verify(casdoor, never()).unlinkUser(anyString(), anyString());
    }

    @Test
    void somethingNotLinked_isANoOp() {
        state(false, "", "");
        Map<String, Object> out = controller.unlink("discord", alice(), on(HOST)).block();
        assertThat(out).containsEntry("linked", false);
        verify(casdoor, never()).unlinkUser(anyString(), anyString());
    }

    @Test
    void aFailedRead_refuses_neverUnlinks() {
        when(casdoor.signInState("alice", LinkedAccountController.LINK_FIELDS))
                .thenReturn(Mono.error(new IllegalStateException("down")));
        assertThatThrownBy(() -> controller.unlink("google", alice(), on(HOST)).block())
                .isInstanceOf(IllegalStateException.class);
        verify(casdoor, never()).unlinkUser(anyString(), anyString());
    }

    @Test
    void anUnknownProvider_isNotFound() {
        assertThatThrownBy(() -> controller.unlink("myspace", alice(), on(HOST)).block())
                .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.status().value()).isEqualTo(404));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theListSaysWhatCanBeTurnedOff() {
        state(false, "g-1", "");
        Map<String, Object> out = controller.list(alice(), on(HOST)).block();
        assertThat(out).containsEntry("passwordSet", false);
        List<Map<String, Object>> methods = (List<Map<String, Object>>) out.get("methods");
        assertThat(methods.stream().map(m -> m.get("provider")).toList()).containsExactly("google", "discord");
        assertThat(methods.get(0)).containsEntry("linked", true).containsEntry("canTurnOff", false);
        assertThat(methods.get(1)).containsEntry("linked", false).containsEntry("canTurnOff", false);
    }

    @Test
    @SuppressWarnings("unchecked")
    void withAPassword_everyLinkedMethodCanBeTurnedOff() {
        state(true, "g-1", "d-7");
        Map<String, Object> out = controller.list(alice(), on(HOST)).block();
        assertThat(out).containsEntry("passwordSet", true);
        List<Map<String, Object>> methods = (List<Map<String, Object>>) out.get("methods");
        assertThat(methods).allSatisfy(m -> assertThat(m).containsEntry("canTurnOff", true));
    }

    @Test
    void theListOffersOnlyThisHostsProviders() {
        state(true, "g-1", "d-7");
        Map<String, Object> out = controller.list(alice(), on("other.example")).block();
        assertThat((List<?>) out.get("methods")).isEmpty();
    }
}

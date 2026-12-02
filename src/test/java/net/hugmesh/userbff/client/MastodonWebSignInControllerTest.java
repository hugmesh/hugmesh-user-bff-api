package net.hugmesh.userbff.client;

import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.CanonicalIdentityResolver;
import net.hugmesh.userbff.config.SecurityConfig;
import net.hugmesh.userbff.hsproxy.ServiceTokenBroker;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * The Mastodon web sign-in is for people who were GRANTED the right to connect their own client (or who moderate or
 * administer); a plain member is refused before the broker is ever asked. Only Mastodon's own cookies are forwarded.
 */
@WebFluxTest(controllers = MastodonWebSignInController.class)
@Import({SecurityConfig.class, CanonicalIdentityResolver.class})
class MastodonWebSignInControllerTest {

    @Autowired ApplicationContext context;
    WebTestClient client;

    @BeforeEach
    void securedClient() {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean ServiceTokenBroker broker;
    @MockitoBean AdminBffInternalClient adminBff;

    private static Collection<GrantedAuthority> authorities(String... names) {
        List<GrantedAuthority> out = new ArrayList<>();
        for (String n : names) out.add(new SimpleGrantedAuthority(n));
        return out;
    }

    @Test
    void aPlainMember_isForbidden_brokerNeverAsked() {
        client.mutateWith(mockJwt().jwt(j -> j.subject("u").claim("mastodon_localpart", "u"))
                        .authorities(authorities("ROLE_USER", "ROLE_MASTODON")))
                .get().uri("/bff/user/mastodon/web-sign-in")
                .exchange().expectStatus().isForbidden();
        verify(broker, never()).mastodonWebSignIn(anyString(), anyList());
    }

    @Test
    void theRefusalIsAReadablePage_notAnEmpty403() {
        client.mutateWith(mockJwt().jwt(j -> j.subject("u").claim("mastodon_localpart", "u"))
                        .authorities(authorities("ROLE_USER")))
                .get().uri("/bff/user/mastodon/web-sign-in")
                .exchange().expectStatus().isForbidden()
                .expectHeader().contentTypeCompatibleWith("text/html")
                .expectBody(String.class).value(b -> org.assertj.core.api.Assertions.assertThat(b)
                        .contains("Ask them to give your account the Mastodon external-client right"));
    }

    @Test
    void matrixExternalClientAlone_isNotEnough() {
        client.mutateWith(mockJwt().jwt(j -> j.subject("u").claim("mastodon_localpart", "u"))
                        .authorities(authorities("ROLE_USER", "ROLE_MATRIX_EXTERNAL_CLIENT")))
                .get().uri("/bff/user/mastodon/web-sign-in")
                .exchange().expectStatus().isForbidden();
        verify(broker, never()).mastodonWebSignIn(anyString(), anyList());
    }

    @Test
    void mastodonExternalClient_isRedirectedBackWithMastodonsCookies_andOnlyMastodonCookiesGoOut() {
        when(broker.mastodonWebSignIn(eq("alice"), any())).thenReturn(Mono.just(
                new ServiceTokenBroker.MastodonWebSignIn(
                        List.of("_session_id=abc; path=/; secure; httponly"),
                        "/oauth/authorize?client_id=x&response_type=code")));
        client.mutateWith(mockJwt().jwt(j -> j.subject("alice").claim("mastodon_localpart", "alice"))
                        .authorities(authorities("ROLE_USER", "ROLE_MASTODON_EXTERNAL_CLIENT")))
                .get().uri("/bff/user/mastodon/web-sign-in")
                .cookie("_session_id", "browser-mastodon")
                .cookie("bff_session", "bff_platform-secret")
                .exchange()
                .expectStatus().isFound()
                .expectHeader().valueEquals("Location", "/oauth/authorize?client_id=x&response_type=code")
                .expectHeader().valueEquals("Set-Cookie", "_session_id=abc; path=/; secure; httponly")
                .expectHeader().valueEquals("Cache-Control", "no-store");
        verify(broker).mastodonWebSignIn(eq("alice"), eq(List.of("_session_id=browser-mastodon")));
    }

    @Test
    void aFirstTimeUser_getsTheAccountCreated_thenIsSignedIn() {
        var ok = new ServiceTokenBroker.MastodonWebSignIn(List.of("_session_id=new"), "/oauth/authorize?client_id=x");
        when(broker.mastodonWebSignIn(eq("alice"), any()))
                .thenReturn(Mono.error(new org.springframework.web.server.ResponseStatusException(
                        org.springframework.http.HttpStatus.CONFLICT, "no Mastodon account to sign in to yet")))
                .thenReturn(Mono.just(ok));
        when(broker.mintMastodon(anyString(), eq("alice"))).thenReturn(Mono.just(
                new net.hugmesh.userbff.hsproxy.MintedToken("t", null, java.time.Instant.now().plusSeconds(60), "alice")));
        client.mutateWith(mockJwt().jwt(j -> j.subject("sub-alice").claim("mastodon_localpart", "alice"))
                        .authorities(authorities("ROLE_USER", "ROLE_MASTODON_EXTERNAL_CLIENT")))
                .get().uri("/bff/user/mastodon/web-sign-in")
                .exchange().expectStatus().isFound()
                .expectHeader().valueEquals("Set-Cookie", "_session_id=new");
        verify(broker).mintMastodon("sub-alice", "alice");
    }

    @Test
    void anAccountSomeoneElseOwns_isAReadablePage_notAWhitelabelError() {
        when(broker.mastodonWebSignIn(anyString(), any()))
                .thenReturn(Mono.error(new org.springframework.web.server.ResponseStatusException(
                        org.springframework.http.HttpStatus.CONFLICT, "no Mastodon account to sign in to yet")));
        when(broker.mintMastodon(anyString(), anyString())).thenReturn(Mono.error(
                new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.CONFLICT)));
        client.mutateWith(mockJwt().jwt(j -> j.subject("s").claim("mastodon_localpart", "bob"))
                        .authorities(authorities("ROLE_USER", "ROLE_MASTODON_EXTERNAL_CLIENT")))
                .get().uri("/bff/user/mastodon/web-sign-in")
                .exchange().expectStatus().isEqualTo(409)
                .expectHeader().contentTypeCompatibleWith("text/html")
                .expectBody(String.class).value(b -> org.assertj.core.api.Assertions.assertThat(b)
                        .contains("could not be signed in to"));
    }

    @Test
    void aModerator_mayAlsoSignIn() {
        when(broker.mastodonWebSignIn(anyString(), any())).thenReturn(Mono.just(
                new ServiceTokenBroker.MastodonWebSignIn(List.of(), "/")));
        client.mutateWith(mockJwt().jwt(j -> j.subject("mo").claim("mastodon_localpart", "mo"))
                        .authorities(authorities("ROLE_USER", "ROLE_MOD")))
                .get().uri("/bff/user/mastodon/web-sign-in")
                .exchange().expectStatus().isFound();
    }
}

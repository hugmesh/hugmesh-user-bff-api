package net.hugmesh.userbff.hsproxy;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Mastodon's web sign-in, as the browser-based OAuth bridge performs it: read the sign-in page (carrying the browser's
 * Mastodon cookies), post the account's email and the service password, and hand back the cookies and a SAME-ORIGIN
 * path to continue to.
 */
class MastodonWebSignInBrokerTest {

    private static final String PAGE =
            "<form><input type=\"hidden\" name=\"authenticity_token\" value=\"tok-123\" autocomplete=\"off\" /></form>";

    private static ServiceTokenBroker broker(ExchangeFunction ex) {
        WebClient hs = WebClient.builder().exchangeFunction(ex).build();
        return new ServiceTokenBroker(hs, hs, "svc-pw", mock(HsTokenCustody.class),
                mock(HsTokenRevocationHashWriter.class));
    }

    @Test
    void signsInWithTheAccountsEmailAndServicePassword_andReturnsCookiesAndASameOriginPath() {
        List<ClientRequest> seen = new ArrayList<>();
        AtomicReference<String> postedBody = new AtomicReference<>();
        ExchangeFunction ex = req -> {
            seen.add(req);
            if (req.method() == HttpMethod.GET) {
                return Mono.just(ClientResponse.create(HttpStatus.OK)
                        .header("Content-Type", MediaType.TEXT_HTML_VALUE)
                        .header("Set-Cookie", "_session_id=fresh; path=/; secure; httponly")
                        .body(PAGE).build());
            }
            return Mono.just(ClientResponse.create(HttpStatus.FOUND)
                    .header("Location", "https://localhost/oauth/authorize?client_id=c1&response_type=code")
                    .header("Set-Cookie", "_session_id=signed-in; path=/; secure; httponly")
                    .build());
        };
        StepVerifier.create(broker(ex).mastodonWebSignIn("Alice", List.of("_session_id=from-browser")))
                .assertNext(r -> {
                    assertThat(r.redirectPath()).isEqualTo("/oauth/authorize?client_id=c1&response_type=code");
                    // one cookie per name, the LAST value wins
                    assertThat(r.setCookies()).containsExactly("_session_id=signed-in; path=/; secure; httponly");
                })
                .verifyComplete();
        assertThat(seen).hasSize(2);
        assertThat(seen.get(0).url().getPath()).isEqualTo("/auth/sign_in");
        assertThat(seen.get(0).headers().getFirst("Cookie")).isEqualTo("_session_id=from-browser");
        // the POST carries the cookie the page just set (the CSRF token belongs to that session)
        assertThat(seen.get(1).headers().getFirst("Cookie")).isEqualTo("_session_id=fresh");
        assertThat(seen.get(1).method()).isEqualTo(HttpMethod.POST);
    }

    @Test
    void aWrongPasswordOrMissingAccount_isAConflict_notASession() {
        ExchangeFunction ex = req -> req.method() == HttpMethod.GET
                ? Mono.just(ClientResponse.create(HttpStatus.OK).body(PAGE).build())
                : Mono.just(ClientResponse.create(HttpStatus.OK).body("<form>Invalid Email or password.</form>").build());
        StepVerifier.create(broker(ex).mastodonWebSignIn("ghost", List.of()))
                .expectErrorSatisfies(e -> assertThat(((ResponseStatusException) e).getStatusCode())
                        .isEqualTo(HttpStatus.CONFLICT))
                .verify();
    }

    @Test
    void aSignInPageWithoutAForm_isABadGateway() {
        ExchangeFunction ex = req -> Mono.just(ClientResponse.create(HttpStatus.OK).body("nothing here").build());
        StepVerifier.create(broker(ex).mastodonWebSignIn("alice", List.of()))
                .expectErrorSatisfies(e -> assertThat(((ResponseStatusException) e).getStatusCode())
                        .isEqualTo(HttpStatus.BAD_GATEWAY))
                .verify();
    }

    @Test
    void sameOriginPath_keepsOnlyPathAndQuery_andRefusesAnythingElse() {
        assertThat(ServiceTokenBroker.sameOriginPath("https://localhost/oauth/authorize?a=1&b=2"))
                .isEqualTo("/oauth/authorize?a=1&b=2");
        assertThat(ServiceTokenBroker.sameOriginPath("/web")).isEqualTo("/web");
        assertThat(ServiceTokenBroker.sameOriginPath("https://evil.example")).isEqualTo("/");
        // a scheme-relative URL keeps only its path: the host is dropped, so the browser stays on the public host
        assertThat(ServiceTokenBroker.sameOriginPath("//evil.example/x")).isEqualTo("/x");
        assertThat(ServiceTokenBroker.sameOriginPath("javascript:alert(1)")).isEqualTo("/");
        assertThat(ServiceTokenBroker.sameOriginPath(null)).isEqualTo("/");
        assertThat(ServiceTokenBroker.sameOriginPath("")).isEqualTo("/");
    }
}

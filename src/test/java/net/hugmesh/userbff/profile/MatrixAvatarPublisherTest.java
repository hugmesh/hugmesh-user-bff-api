package net.hugmesh.userbff.profile;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import net.hugmesh.userbff.auth.CanonicalIdentityResolver;
import net.hugmesh.userbff.hsproxy.HsTokenCustody;
import net.hugmesh.userbff.hsproxy.ServiceTokenBroker;

class MatrixAvatarPublisherTest {

    private final List<String> calls = new ArrayList<>();
    private final HsTokenCustody custody = mock(HsTokenCustody.class);
    private final Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject("owner-1").build();

    private WebClient matrix(boolean failUpload) {
        return WebClient.builder().exchangeFunction(req -> {
            calls.add(req.method() + " " + req.url().getPath() + " auth=" + req.headers().getFirst("Authorization"));
            String body = req.url().getPath().contains("upload") ? "{\"content_uri\":\"mxc://hs/abc\"}"
                    : req.url().getPath().contains("whoami") ? "{\"user_id\":\"@a:hs\"}" : "{}";
            if (failUpload && req.url().getPath().contains("upload")) {
                return Mono.just(ClientResponse.create(HttpStatus.FORBIDDEN).build());
            }
            return Mono.just(ClientResponse.create(HttpStatus.OK)
                    .header("Content-Type", MediaType.APPLICATION_JSON_VALUE).body(body).build());
        }).build();
    }

    private MatrixAvatarPublisher publisher(boolean enabled, boolean failUpload) {
        when(custody.cipherAvailable()).thenReturn(true);
        when(custody.loadAccessToken(eq("owner-1"), any())).thenReturn(Mono.just("usertok"));
        return new MatrixAvatarPublisher(enabled, matrix(failUpload), custody,
                mock(ServiceTokenBroker.class), mock(CanonicalIdentityResolver.class));
    }

    @Test
    void dark_by_default_touches_nothing() {
        publisher(false, false).publish(jwt, new byte[]{1}, "image/png").block();
        assertThat(calls).isEmpty();
        verify(custody, never()).loadAccessToken(any(), any());
    }

    @Test
    void uploads_then_sets_the_profile_avatar_as_the_caller() {
        publisher(true, false).publish(jwt, new byte[]{1}, "image/png").block();
        assertThat(calls).hasSize(3);
        assertThat(calls.get(0)).startsWith("POST /_matrix/media/v3/upload").endsWith("auth=Bearer usertok");
        assertThat(calls.get(1)).startsWith("GET /_matrix/client/v3/account/whoami");
        assertThat(calls.get(2)).startsWith("PUT /_matrix/client/v3/profile/").contains("avatar_url");
    }

    @Test
    void a_homeserver_refusal_is_swallowed_never_failing_the_upload() {
        publisher(true, true).publish(jwt, new byte[]{1}, "image/png").block();
        assertThat(calls).hasSize(1);
    }
}

package net.hugmesh.userbff.profile;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.jwt.Jwt;
import reactor.core.publisher.Mono;

class PasswordChangeRequiredFilterTest {

    private static Jwt jwt() {
        return new Jwt("t", Instant.now(), Instant.now().plusSeconds(60), Map.of("alg", "none"),
                Map.of("sub", "u1", "preferred_username", "newbie"));
    }

    private static MockServerWebExchange run(String path, boolean flagged) {
        ProfileService profiles = mock(ProfileService.class);
        when(profiles.mustChangePassword("newbie")).thenReturn(Mono.just(flagged));
        PasswordChangeRequiredFilter f = new PasswordChangeRequiredFilter(new org.springframework.beans.factory.support.StaticListableBeanFactory(java.util.Map.of("p", profiles)).getBeanProvider(ProfileService.class));
        MockServerWebExchange ex = MockServerWebExchange.from(MockServerHttpRequest.get(path));
        f.filter(ex, e -> Mono.empty())
                .contextWrite(ReactiveSecurityContextHolder.withSecurityContext(
                        Mono.just(new SecurityContextImpl(new TestingAuthenticationToken(jwt(), null)))))
                .block();
        return ex;
    }

    @Test
    void aFlaggedAccountIsRefusedEverywhereButTheChange() {
        assertThat(run("/bff/user/profile", true).getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(run("/bff/user/profile/password", true).getResponse().getStatusCode()).isNotEqualTo(HttpStatus.FORBIDDEN);
        assertThat(run("/bff/session", true).getResponse().getStatusCode()).isNotEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void anUnflaggedAccountIsUntouched() {
        assertThat(run("/bff/user/profile", false).getResponse().getStatusCode()).isNotEqualTo(HttpStatus.FORBIDDEN);
    }
}

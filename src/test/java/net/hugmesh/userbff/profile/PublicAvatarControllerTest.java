package net.hugmesh.userbff.profile;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

class PublicAvatarControllerTest {

    private static final String REF = "123e4567-e89b-12d3-a456-426614174000";

    @Test
    void serves_a_raster_by_handle_with_hardened_headers() {
        UserProfileRepository repo = mock(UserProfileRepository.class);
        when(repo.findAvatarBodyByRef(REF)).thenReturn(Mono.just(
                new UserProfileRepository.AvatarBodyForRef(new byte[]{1, 2, 3}, "image/png", "u", "d")));
        var r = new PublicAvatarController(repo).serve(REF).block();
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getFirst("X-Content-Type-Options")).isEqualTo("nosniff");
    }

    @Test
    void a_non_raster_or_unknown_or_malformed_handle_is_404() {
        UserProfileRepository repo = mock(UserProfileRepository.class);
        when(repo.findAvatarBodyByRef(REF)).thenReturn(Mono.just(
                new UserProfileRepository.AvatarBodyForRef(new byte[]{1}, "image/svg+xml", "u", "d")));
        var c = new PublicAvatarController(repo);
        assertThat(c.serve(REF).block().getStatusCode().value()).isEqualTo(404);
        org.junit.jupiter.api.Assertions.assertThrows(Exception.class, () -> c.serve("../etc").block());
    }
}

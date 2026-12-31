package net.hugmesh.userbff.profile;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

class DiscordProfileImportTest {

    static final String PICTURE = "https://cdn.discordapp.com/avatars/1/a.png?size=256";
    static final byte[] PNG = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'};

    final ProfileService profiles = mock(ProfileService.class);
    final AvatarService avatars = mock(AvatarService.class);
    final CasdoorUserClient casdoor = mock(CasdoorUserClient.class);
    final List<String> asked = new ArrayList<>();
    byte[] answer = PNG;
    final DiscordProfileImport copy = new DiscordProfileImport(profiles, avatars, casdoor, WebClient.builder().exchangeFunction(r -> {
        asked.add(r.url().toString());
        return Mono.just(ClientResponse.create(HttpStatus.OK).body(Flux.just(new DefaultDataBufferFactory().wrap(answer))).build());
    }).build());

    @BeforeEach
    void prepared() {
        has(PICTURE, "Nin \u2728");
        lenient().when(profiles.save(any(), any(), any(), any())).thenReturn(Mono.just(UserProfile.empty("sub")));
        lenient().when(avatars.uploadAndStore(any(), any(), any(), any())).thenReturn(Mono.just("mxc://x/y"));
    }

    private void has(String avatar, String name) {
        when(casdoor.linkOf("nin", "avatar")).thenReturn(Mono.just(Optional.of(avatar)));
        lenient().when(casdoor.linkOf("nin", "displayName")).thenReturn(Mono.just(Optional.of(name)));
    }

    private boolean run() {
        return Boolean.TRUE.equals(copy.run("sub", "nin", "d", UserProfile.empty("sub")).block());
    }

    @Test
    void copiesNameAndPictureOnce() {
        assertThat(run()).isTrue();
        assertThat(asked).containsExactly(PICTURE);
        verify(avatars).uploadAndStore("sub", PNG, "image/png", "d");
        verify(profiles).save(eq("sub"), eq("nin"), argThat(p -> p.displayName().equals("Nin \u2728") && p.screenReaderName().equals("nin")), eq("d"));
        assertThat(run()).isFalse();
        verify(casdoor, times(1)).linkOf("nin", "avatar");
    }

    @Test
    void readsPicturesFromDiscordOnly() {
        for (String other : List.of("", "http://cdn.discordapp.com/a.png", "https://cdn.discordapp.com.evil.example/a.png",
                "https://cdn.discordapp.com@evil.example/a.png", "https://cdn.discordapp.com:8443/a.png", "https://10.0.0.1/a.png", "not a url")) {
            assertThat(DiscordProfileImport.fromDiscord(other)).as(other).isFalse();
        }
        has("https://10.0.0.1/a.png", "Nin");
        assertThat(run()).isFalse();
        assertThat(asked).isEmpty();
        verify(profiles, never()).save(any(), any(), any(), any());
    }

    @Test
    void keepsWhatThePersonAlreadyHas() {
        UserProfile own = new UserProfile("sub", null, null, null, "Mine", "internal", false, null, null, "mxc://own");
        assertThat(copy.run("sub", "nin", "d", own).block()).isFalse();
        verify(casdoor, never()).linkOf(any(), any());
    }

    @Test
    void aRefusedNameOrSomethingThatIsNoPictureDoesNotBreakTheProfile() {
        when(profiles.save(any(), any(), any(), any())).thenReturn(Mono.error(new IllegalArgumentException("confusable")));
        assertThat(run()).isTrue();
        answer = "<svg/>".getBytes();
        assertThat(copy.run("other", "nin", "d", UserProfile.empty("other")).block()).isFalse();
        when(casdoor.linkOf("nin", "avatar")).thenReturn(Mono.error(new IllegalStateException("down")));
        assertThat(copy.run("third", "nin", "d", UserProfile.empty("third")).block()).isFalse();
    }
}

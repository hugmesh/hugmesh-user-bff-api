package net.hugmesh.userbff.discord;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.AdminBffInternalClient.MeshUserView;
import net.hugmesh.userbff.hsproxy.HsTokenCustody;
import net.hugmesh.userbff.prefstore.UserPreferencesStoreRepository;
import net.hugmesh.userbff.profile.CasdoorUserClient;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

class DiscordPeopleServiceTest {

    static final String ISS = "https://id.brandx.example";

    final AdminBffInternalClient admin = mock(AdminBffInternalClient.class);
    final CasdoorUserClient casdoor = mock(CasdoorUserClient.class);
    final HsTokenCustody custody = mock(HsTokenCustody.class);
    final UserPreferencesStoreRepository prefs = mock(UserPreferencesStoreRepository.class);
    DiscordPeopleService service;

    @BeforeEach
    void setUp() {
        WebClient hs = WebClient.builder().exchangeFunction(r -> {
            assertThat(r.headers().getFirst("Authorization")).isEqualTo("Bearer hs-token");
            return Mono.just(ClientResponse.create(HttpStatus.OK).header("Content-Type", "application/json")
                    .body("{\"joined_rooms\":[\"!in:hs\"]}").build());
        }).build();
        when(custody.loadAccessToken(anyString(), anyString())).thenReturn(Mono.just("hs-token"));
        when(admin.discordRoomPeople("!in:hs")).thenReturn(Mono.just(Map.of("channel", "art", "people", List.of(
                Map.of("id", "1", "name", "Ann"), Map.of("id", "2", "name", "Bo"), Map.of("id", "3", "name", "Cy")))));
        when(casdoor.linksOf("custom")).thenReturn(Mono.just(Map.of("1", "ann", "2", "bo", "9", "elsewhere")));
        when(admin.lookupMeshUsers(any(), anyBoolean(), anyList())).thenAnswer(i -> Mono.just(((List<String>) i.getArgument(2)).stream()
                .map(n -> new MeshUserView(n, n + "-mx", "brandx", "member", "sub-" + n, null)).toList()));
        when(prefs.find(anyString(), anyString(), any())).thenReturn(Mono.empty());
        service = new DiscordPeopleService(admin, casdoor, custody, hs,
                new PrincipalDomain(new DomainRegistry(ISS, ISS + "=brandx")), prefs);
    }

    private static Jwt jwt(String sub, String... roles) {
        return Jwt.withTokenValue("t").header("alg", "none").subject(sub).issuer(ISS).issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60)).claim("roles", List.of(roles)).build();
    }

    @SuppressWarnings("unchecked")
    private List<Object> accounts(Jwt who) {
        var people = (List<Map<String, Object>>) service.roomPeople("!in:hs", who).block().get("people");
        assertThat(people).extracting(p -> p.get("name")).containsExactly("Ann", "Bo", "Cy");
        return people.stream().map(p -> p.get("account") == null ? "-" : ((DiscordPeopleService.Account) p.get("account")).username())
                .map(Object.class::cast).toList();
    }

    @Test
    void aModeratorSeesEveryMatch() {
        assertThat(accounts(jwt("sub-x", "user", "mod"))).containsExactly("ann", "bo", "-");
    }

    @Test
    void aMemberSeesTheirOwnMatchAndOnlyThoseWhoShowTheirs() {
        assertThat(accounts(jwt("sub-x", "user"))).containsExactly("-", "-", "-");
        assertThat(accounts(jwt("sub-ann", "user"))).containsExactly("ann", "-", "-");
        when(prefs.find(eq("sub-bo"), eq("discord.show-link"), any())).thenReturn(Mono.just("true"));
        assertThat(accounts(jwt("sub-x", "user"))).containsExactly("-", "bo", "-");
    }

    @Test
    void someoneOutsideTheRoomIsRefusedBeforeDiscordIsAsked() {
        assertThatThrownBy(() -> service.roomPeople("!other:hs", jwt("sub-x", "user", "mod")).block()).isInstanceOf(ApiException.class);
        when(custody.loadAccessToken(anyString(), anyString())).thenReturn(Mono.empty());
        assertThatThrownBy(() -> service.roomPeople("!in:hs", jwt("sub-x", "user")).block()).isInstanceOf(ApiException.class);
        verify(admin, never()).discordRoomPeople("!other:hs");
        verify(admin, never()).discordRoomPeople("!in:hs");
    }

    @Test
    void aRoomWithoutAChannelIsEmpty() {
        when(admin.discordRoomPeople("!in:hs")).thenReturn(Mono.empty());
        assertThat(service.roomPeople("!in:hs", jwt("sub-x", "user")).block()).isNull();
    }

    @Test
    void theModeratorsListIsScopedToTheirDomain() {
        assertThat(service.accounts(jwt("sub-x", "mod")).block()).extracting(DiscordPeopleService.Account::discordId)
                .containsExactlyInAnyOrder("1", "2", "9");
        verify(admin).lookupMeshUsers(eq("brandx"), eq(false), anyList());
    }
}

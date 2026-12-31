package net.hugmesh.userbff.discord;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.hugmesh.commons.security.Roles;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.OAuthProvider;
import net.hugmesh.userbff.hsproxy.HsServiceTokenRow;
import net.hugmesh.userbff.hsproxy.HsTokenCustody;
import net.hugmesh.userbff.prefstore.UserPreferencesService;
import net.hugmesh.userbff.prefstore.UserPreferencesStoreRepository;
import net.hugmesh.userbff.profile.CasdoorUserClient;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Who is who between Discord and the mesh. A person is matched only by the Discord account they linked themselves
 * (Discord's own id, never a name). Moderators and administrators see every match in their domain; anyone else sees
 * their own, and those of people who chose to show it.
 */
@Service
public class DiscordPeopleService {

    /** admin-bff's lookup takes 50 names. */
    private static final int LOOKUP = 50;
    private static final Duration LINKS_KEPT = Duration.ofSeconds(60);

    /** One person with both accounts. */
    public record Account(String discordId, String username, String matrixLocalpart) { }

    private record Known(Account account, String subject) { }

    private final AdminBffInternalClient admin;
    private final HsTokenCustody custody;
    private final WebClient homeserver;
    private final PrincipalDomain domains;
    private final UserPreferencesStoreRepository preferences;
    private final Mono<Map<String, String>> links;

    @Autowired
    public DiscordPeopleService(AdminBffInternalClient admin, CasdoorUserClient casdoor, HsTokenCustody custody,
                                @Qualifier("matrixProxyWebClient") WebClient homeserver, PrincipalDomain domains,
                                UserPreferencesStoreRepository preferences) {
        this.admin = admin;
        this.custody = custody;
        this.homeserver = homeserver;
        this.domains = domains;
        this.preferences = preferences;
        // A failed read is not kept: the next request asks again.
        this.links = Mono.defer(() -> casdoor.linksOf(OAuthProvider.DISCORD.casdoorUserField()))
                .cache(v -> LINKS_KEPT, e -> Duration.ZERO, () -> Duration.ZERO);
    }

    /** The people who can read the Discord channel behind the room, for someone who is in the room. */
    public Mono<Map<String, Object>> roomPeople(String room, Jwt jwt) {
        return inRoom(room, jwt).flatMap(yes -> yes ? admin.discordRoomPeople(room)
                        : Mono.error(new ApiException(HttpStatus.FORBIDDEN, "only people in the room can see this")))
                .flatMap(found -> {
                    List<Map<String, Object>> people = people(found);
                    Set<String> ids = new HashSet<>();
                    people.forEach(p -> ids.add(String.valueOf(p.get("id"))));
                    return known(ids, jwt).flatMap(all -> shown(all, jwt)).map(accounts -> {
                        Map<String, Object> out = new LinkedHashMap<>(found);
                        out.put("people", people.stream().map(p -> with(p, accounts.get(String.valueOf(p.get("id"))))).toList());
                        return out;
                    });
                });
    }

    /** Every match in the caller's domain, for moderators and administrators. */
    public Mono<List<Account>> accounts(Jwt jwt) {
        return known(null, jwt).map(all -> all.stream().map(Known::account).toList());
    }

    private Mono<Boolean> inRoom(String room, Jwt jwt) {
        return custody.loadAccessToken(jwt.getSubject(), HsServiceTokenRow.PLATFORM_MATRIX)
                .flatMap(token -> homeserver.get().uri("/_matrix/client/v3/joined_rooms")
                        .headers(h -> h.setBearerAuth(token)).retrieve().bodyToMono(Map.class)
                        .map(r -> r.get("joined_rooms") instanceof List<?> rooms && rooms.contains(room)))
                .defaultIfEmpty(false);
    }

    /** The linked accounts among these Discord ids (null: all), as the caller's domain knows them. */
    private Mono<List<Known>> known(Set<String> ids, Jwt jwt) {
        return links.flatMap(all -> {
            Map<String, String> idOf = new HashMap<>();
            all.forEach((id, username) -> {
                if (ids == null || ids.contains(id)) {
                    idOf.put(username, id);
                }
            });
            return lookUp(idOf, jwt);
        });
    }

    /** {@code idOf}: username to Discord id. */
    private Mono<List<Known>> lookUp(Map<String, String> idOf, Jwt jwt) {
        return Flux.fromIterable(idOf.keySet()).buffer(LOOKUP)
                .concatMap(names -> admin.lookupMeshUsers(domains.forScope(jwt), Roles.isSuperadmin(jwt), names))
                .flatMapIterable(rows -> rows).filter(u -> idOf.containsKey(u.username()))
                .map(u -> new Known(new Account(idOf.get(u.username()), u.username(), u.matrixLocalpart()), u.subject()))
                .collectList();
    }

    private Mono<Map<String, Account>> shown(List<Known> all, Jwt jwt) {
        boolean staff = isStaff(jwt);
        return Flux.fromIterable(all).filterWhen(k -> {
            if (staff || jwt.getSubject().equals(k.subject())) {
                return Mono.just(true);
            }
            return k.subject() == null ? Mono.just(false)
                    : preferences.find(k.subject(), UserPreferencesService.DISCORD_SHOW_LINK, null)
                            .map("true"::equals).defaultIfEmpty(false).onErrorReturn(false);
        }).collectMap(k -> k.account().discordId(), Known::account);
    }

    static boolean isStaff(Jwt jwt) {
        return Roles.isSuperadmin(jwt) || Roles.has(jwt, "ADMIN") || Roles.has(jwt, "MOD");
    }

    private static Map<String, Object> with(Map<String, Object> person, Account account) {
        Map<String, Object> out = new LinkedHashMap<>(person);
        out.put("account", account);
        return out;
    }

    private static List<Map<String, Object>> people(Map<String, Object> found) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (found.get("people") instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) {
                    Map<String, Object> p = new LinkedHashMap<>();
                    m.forEach((k, v) -> p.put(String.valueOf(k), v));
                    out.add(p);
                }
            }
        }
        return out;
    }
}

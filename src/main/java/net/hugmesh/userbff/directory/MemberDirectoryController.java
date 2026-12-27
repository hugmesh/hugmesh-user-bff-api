package net.hugmesh.userbff.directory;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.security.Roles;
import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.AdminBffInternalClient.MeshUserView;
import net.hugmesh.userbff.profile.UserProfileRepository;
import net.hugmesh.userbff.profile.UserProfileRepository.DirectoryCard;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * The type-to-find box behind "start a chat", "invite to a room" and "invite to a game":
 * {@code GET /bff/user/directory/search?q=&limit=} returns mesh users on the CALLER'S OWN domain, or every
 * domain for a SUPERADMIN.
 *
 * <p>There is deliberately NO {@code domain} parameter: the scope comes from the caller's validated JWT
 * ({@link PrincipalDomain#forScope}, which fails closed for an unresolved issuer), so a member of one
 * domain cannot name another. admin-bff applies the scope, the cap (25) and the minimum fragment (2
 * characters); this adds a per-subject rate limit. Rows are username, Matrix localpart and domain,
 * never an e-mail address.
 *
 * <p>Each row also carries the person's card (hugmesh-generator#1565, phase 1), read here from their own
 * profile: the display name, pronouns and spoken name they set, their picture by its public serve handle
 * and their card page when they turned it on. Nothing else of the profile. A domain whose admin or
 * moderator turned member search off answers with no rows (admin-bff applies that).
 */
@RestController
@RequestMapping("/bff/user/directory")
@Validated
public class MemberDirectoryController {

    private static final Logger log = LoggerFactory.getLogger(MemberDirectoryController.class);

    /** Where the picture behind a serve handle is fetched, without a session. */
    static final String AVATAR_PATH = "/bff/user/avatar/public/";
    /** A signed-in member's view of a person's card page. */
    static final String CARD_PATH = "/bff/user/card/";

    private final AdminBffInternalClient admin;
    private final PrincipalDomain principalDomain;
    private final DirectoryRateLimiter limiter;
    private final UserProfileRepository profiles;

    public MemberDirectoryController(AdminBffInternalClient admin, PrincipalDomain principalDomain,
                                     DirectoryRateLimiter limiter, UserProfileRepository profiles) {
        this.admin = admin;
        this.principalDomain = principalDomain;
        this.limiter = limiter;
        this.profiles = profiles;
    }

    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Find mesh users by name (own domain; every domain for a superadmin).")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Up to limit matches, best first (empty under 2 characters)."),
        @ApiResponse(responseCode = "401", description = "Missing or invalid Casdoor JWT."),
        @ApiResponse(responseCode = "429", description = "Too many lookups; keep typing slower.")
    })
    @GetMapping("/search")
    public Mono<List<MeshUserView>> search(
            @AuthenticationPrincipal Jwt jwt,
            @RequestParam(name = "q", required = false, defaultValue = "") @Size(max = 200) String q,
            @RequestParam(name = "limit", required = false, defaultValue = "10") @Min(1) @Max(25) int limit) {
        if (!limiter.tryAcquire(jwt.getSubject())) {
            return Mono.error(new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "too many lookups"));
        }
        boolean superadmin = Roles.isSuperadmin(jwt);
        String scope = principalDomain.forScope(jwt);   // null = superadmin; "__deny__" = unresolved issuer
        return admin.searchMeshUsers(scope, superadmin, q, limit).flatMap(this::withCards).map(rows -> reveal(rows, jwt));
    }

    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Label people you already have by exact name (own domain; every domain for a superadmin).")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "The matching mesh users, with their public staff tier."),
        @ApiResponse(responseCode = "401", description = "Missing or invalid Casdoor JWT."),
        @ApiResponse(responseCode = "429", description = "Too many lookups; slow down.")
    })
    @GetMapping("/lookup")
    public Mono<List<MeshUserView>> lookup(
            @AuthenticationPrincipal Jwt jwt,
            @RequestParam(name = "names", required = false, defaultValue = "") @NotNull
            @Size(max = 50) List<@Size(max = 200) String> names) {
        if (!limiter.tryAcquire(jwt.getSubject())) {
            return Mono.error(new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "too many lookups"));
        }
        boolean superadmin = Roles.isSuperadmin(jwt);
        String scope = principalDomain.forScope(jwt);   // null = superadmin; "__deny__" = unresolved issuer
        return admin.lookupMeshUsers(scope, superadmin, names).flatMap(this::withCards).map(rows -> reveal(rows, jwt));
    }

    /** The body of a visibility change. */
    public record VisibilityRequest(boolean hidden) {
    }

    /**
     * A member hides from (or returns to) the directory search the type-to-find boxes read. The subject is the
     * caller's own, from their validated JWT: there is no way to name another member. Visible by default.
     */
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Hide yourself from, or return to, the member directory search.",
            operationId = "memberDirectorySetVisibility")
    @PutMapping("/visibility")
    public Mono<AdminBffInternalClient.DirectoryVisibility> setVisibility(
            @AuthenticationPrincipal Jwt jwt, @RequestBody VisibilityRequest body) {
        return admin.setDirectoryHidden(jwt.getSubject(), body.hidden())
                .flatMap(v -> withDomainSwitch(v, jwt));
    }

    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Are you hidden from the member directory search.",
            operationId = "memberDirectoryVisibility")
    @GetMapping("/visibility")
    public Mono<AdminBffInternalClient.DirectoryVisibility> visibility(@AuthenticationPrincipal Jwt jwt) {
        return admin.directoryVisibility(jwt.getSubject()).flatMap(v -> withDomainSwitch(v, jwt));
    }

    /**
     * Add whether the caller's own domain lets members be found at all. Left null when it cannot be told:
     * a superadmin (no one domain), an unresolved issuer, or admin-bff not answering.
     */
    private Mono<AdminBffInternalClient.DirectoryVisibility> withDomainSwitch(
            AdminBffInternalClient.DirectoryVisibility v, Jwt jwt) {
        String scope = principalDomain.forScope(jwt);
        if (scope == null || "__deny__".equals(scope)) {
            return Mono.just(new AdminBffInternalClient.DirectoryVisibility(v.hidden(), null));
        }
        return admin.directoryDiscovery(scope)
                .map(d -> new AdminBffInternalClient.DirectoryVisibility(v.hidden(), d.enabled()))
                .onErrorResume(e -> {
                    log.debug("[directory] could not read the domain search switch: {}", e.toString());
                    return Mono.empty();
                })
                .defaultIfEmpty(new AdminBffInternalClient.DirectoryVisibility(v.hidden(), null));
    }

    /**
     * Fill each row's card from the person's own profile, keyed by the subject admin-bff returned (before
     * {@link #reveal} drops it for callers who do not manage grants). A failed read leaves the rows without
     * cards rather than failing the search.
     */
    Mono<List<MeshUserView>> withCards(List<MeshUserView> rows) {
        List<String> subjects = rows.stream().map(MeshUserView::subject).filter(Objects::nonNull).distinct().toList();
        if (subjects.isEmpty()) {
            return Mono.just(rows);
        }
        return profiles.directoryCards(subjects)
                .collectMap(DirectoryCard::userId)
                .map(cards -> rows.stream().map(r -> withCard(r, cards)).toList())
                .onErrorResume(e -> {
                    log.warn("[directory] could not read profile cards; rows go without them: {}", e.toString());
                    return Mono.just(rows);
                });
    }

    private static MeshUserView withCard(MeshUserView r, Map<String, DirectoryCard> cards) {
        DirectoryCard c = r.subject() == null ? null : cards.get(r.subject());
        if (c == null) {
            return r;
        }
        return new MeshUserView(r.username(), r.matrixLocalpart(), r.domain(), r.roleGroup(), r.subject(),
                r.identity(), c.displayName(), c.pronouns(), c.screenReaderName(),
                c.avatarRef() == null ? null : AVATAR_PATH + c.avatarRef(),
                c.cardLabel() == null ? null : CARD_PATH + c.cardLabel());
    }

    /**
     * The Casdoor subject id (games access rules) and the {@code provider:handle} identity (wiki, tube and owncast
     * "User subject" boxes) are what access-grant rules key on. The identity contains the invite handle, an e-mail
     * address, so both are returned by admin-bff for this BFF and shown ONLY to a caller who manages grants:
     * ADMIN, SUPERADMIN, MOD or any service admin role ({@code *_ADMIN}, e.g. GAMES_ADMIN). Everyone else gets
     * {@code subject = null} and {@code identity = null} on every row.
     */
    static List<MeshUserView> reveal(List<MeshUserView> rows, Jwt jwt) {
        if (managesGrants(jwt)) {
            return rows;
        }
        return rows.stream()
                .map(u -> new MeshUserView(u.username(), u.matrixLocalpart(), u.domain(), u.roleGroup(), null, null,
                        u.displayName(), u.pronouns(), u.screenReaderName(), u.avatarUrl(), u.cardUrl()))
                .toList();
    }

    static boolean managesGrants(Jwt jwt) {
        if (Roles.isSuperadmin(jwt)) {
            return true;
        }
        for (String raw : Roles.fromJwt(jwt)) {
            String r = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT).replaceFirst("^ROLE_", "");
            if (r.equals("ADMIN") || r.equals("SUPERADMIN") || r.equals("MOD") || r.endsWith("_ADMIN")) {
                return true;
            }
        }
        return false;
    }
}

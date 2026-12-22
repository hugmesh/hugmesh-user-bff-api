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
import net.hugmesh.userbff.security.PrincipalDomain;

import java.util.List;
import java.util.Locale;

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
 */
@RestController
@RequestMapping("/bff/user/directory")
@Validated
public class MemberDirectoryController {

    private final AdminBffInternalClient admin;
    private final PrincipalDomain principalDomain;
    private final DirectoryRateLimiter limiter;

    public MemberDirectoryController(AdminBffInternalClient admin, PrincipalDomain principalDomain,
                                     DirectoryRateLimiter limiter) {
        this.admin = admin;
        this.principalDomain = principalDomain;
        this.limiter = limiter;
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
        return admin.searchMeshUsers(scope, superadmin, q, limit).map(rows -> reveal(rows, jwt));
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
        return admin.lookupMeshUsers(scope, superadmin, names).map(rows -> reveal(rows, jwt));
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
        return admin.setDirectoryHidden(jwt.getSubject(), body.hidden());
    }

    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Are you hidden from the member directory search.",
            operationId = "memberDirectoryVisibility")
    @GetMapping("/visibility")
    public Mono<AdminBffInternalClient.DirectoryVisibility> visibility(@AuthenticationPrincipal Jwt jwt) {
        return admin.directoryVisibility(jwt.getSubject());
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
                .map(u -> new MeshUserView(u.username(), u.matrixLocalpart(), u.domain(), u.roleGroup(), null, null))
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

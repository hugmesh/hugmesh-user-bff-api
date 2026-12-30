package net.hugmesh.userbff.appearance;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Map;
import java.util.Set;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * The look default an admin set for the member's own domain, per remote
 * (hugmesh-generator#1582): {@code GET /bff/user/appearance/defaults/mastodon} or {@code .../matrix}.
 *
 * <p>Served here because {@code /bff/user/**} is routed for every member, while admin-bff's own
 * member read has no front-gateway row and is refused. The domain comes from the validated JWT.
 * The answer is FAIL-SOFT: if admin-bff cannot be asked, the member gets an empty default and the
 * client falls back to its built-in look, so a look default can never block the chat loading.
 */
@Tag(name = "Appearance", description = "The theme options this member may choose from.")
@RestController
@RequestMapping("/bff/user/appearance/defaults")
@PreAuthorize("hasRole('USER')")
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Spring constructor injection: the container owns these singleton collaborators and they are never mutated.")
public class AppearanceDefaultsController {

    private static final Logger log = LoggerFactory.getLogger(AppearanceDefaultsController.class);

    /** The remotes that have an admin look default. */
    static final Set<String> REMOTES = Set.of("mastodon", "matrix");

    private final AdminBffInternalClient admin;
    private final PrincipalDomain principalDomain;

    public AppearanceDefaultsController(AdminBffInternalClient admin, PrincipalDomain principalDomain) {
        this.admin = admin;
        this.principalDomain = principalDomain;
    }

    @Operation(summary = "My domain's look default for one remote", operationId = "appearanceDefaults")
    @GetMapping("/{remote}")
    public Mono<Map<String, Object>> defaults(@PathVariable("remote") String remote,
                                              @AuthenticationPrincipal Jwt jwt) {
        if (!REMOTES.contains(remote)) {
            return Mono.error(ApiException.notFound("no appearance default for " + remote));
        }
        String scope = principalDomain.forScope(jwt);
        if (scope == null || scope.startsWith("__")) {
            // A superadmin, or an issuer no domain owns: no domain default applies.
            return Mono.just(Map.of());
        }
        return admin.appearanceDefault(remote, scope)
                .onErrorResume(e -> {
                    log.debug("[appearance] {} default for {} unreadable, serving none: {}", remote, scope, e.toString());
                    return Mono.just(Map.of());
                });
    }
}

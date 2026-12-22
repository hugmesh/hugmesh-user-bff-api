package net.hugmesh.userbff.appearance;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import java.util.Comparator;
import java.util.List;
import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.AdminBffInternalClient.ThemeResolution;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Asks admin-bff what theme a member gets and may pick (hugmesh-generator#1583). The domain and the
 * roles come from the caller's VALIDATED JWT; the browser names neither. A save of the theme key is
 * checked here; if the policy cannot be read the save is refused (503) rather than waved through,
 * because a forced theme must not be bypassable by an outage.
 */
@Component
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Spring constructor injection: the container owns these singleton collaborators and they are never mutated.")
public class ThemePolicyGuard {

    /** Most privileged first: the first matching role rule wins when roles disagree. */
    private static final List<String> RANK = List.of("SUPERADMIN", "ADMIN", "MODERATOR", "MOD", "USER");
    static final String PLATFORM_DEFAULT = "dark";

    private final AdminBffInternalClient admin;
    private final PrincipalDomain principalDomain;

    public ThemePolicyGuard(AdminBffInternalClient admin, PrincipalDomain principalDomain) {
        this.admin = admin;
        this.principalDomain = principalDomain;
    }

    /** The caller's authorities as role tokens ("ROLE_ADMIN" is "ADMIN"), most privileged first. */
    static List<String> rolesOf(java.util.Collection<? extends GrantedAuthority> authorities) {
        return authorities.stream().map(GrantedAuthority::getAuthority)
                .filter(a -> a.startsWith("ROLE_")).map(a -> a.substring(5)).distinct()
                .sorted(Comparator.<String>comparingInt(r -> RANK.contains(r) ? RANK.indexOf(r) : RANK.size())
                        .thenComparing(Comparator.naturalOrder()))
                .toList();
    }

    /** The domain to resolve against; a superadmin or an unresolved issuer has no domain policy. */
    String domainOf(Jwt jwt) {
        String scope = principalDomain.forScope(jwt);
        return scope == null || scope.startsWith("__") ? "" : scope;
    }

    public Mono<ThemeResolution> resolve(Jwt jwt,
                                         java.util.Collection<? extends GrantedAuthority> authorities,
                                         String pick) {
        return admin.themePolicy(domainOf(jwt), rolesOf(authorities), jwt.getSubject(), pick, PLATFORM_DEFAULT)
                .onErrorMap(e -> !(e instanceof ApiException),
                        e -> ApiException.serviceUnavailable("The theme policy could not be read; try again shortly."));
    }

    /** Completes if {@code candidate} is allowed, else a 400 that says why. */
    public Mono<Void> require(Jwt jwt, java.util.Collection<? extends GrantedAuthority> authorities,
                              String candidate) {
        return resolve(jwt, authorities, candidate).flatMap(r -> {
            if (r.permits(candidate)) {
                return Mono.<Void>empty();
            }
            return Mono.error(ApiException.badRequest(r.forced()
                    ? "This domain requires the " + r.theme() + " theme."
                    : "That theme is not allowed here."));
        });
    }
}

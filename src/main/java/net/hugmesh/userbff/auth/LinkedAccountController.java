package net.hugmesh.userbff.auth;

import io.swagger.v3.oas.annotations.Operation;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.profile.CasdoorUserClient;
import net.hugmesh.userbff.profile.ProfileController;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * A signed-in person adds or removes Google / Discord as ways to sign in to their OWN account.
 *
 * <ul>
 *   <li>{@code GET /bff/user/linked-accounts}: per provider this host offers, whether it is linked. Never a
 *       token or the provider's id.</li>
 *   <li>{@code GET /bff/user/linked-accounts/{provider}/start}: the browser goes to the provider; the way back is
 *       the same callback sign-in uses (no new redirect address to register), carrying a LINK state sealed with the
 *       account's name.</li>
 *   <li>{@code DELETE /bff/user/linked-accounts/{provider}}: turn that way of signing in off.</li>
 * </ul>
 *
 * <p>The password is never touched here and cannot be removed: an account made from a provider sign-in is held by
 * Casdoor's must-change flag until its owner chooses a password ({@code POST /bff/user/profile/password/initial}),
 * so every account that can use the rest of the API has one.
 */
@RestController
@RequestMapping("/bff/user/linked-accounts")
@PreAuthorize("hasRole('USER')")
public class LinkedAccountController {

    private final OAuthSettings settings;
    private final OAuthController oauth;
    private final CasdoorUserClient casdoor;

    public LinkedAccountController(OAuthSettings settings, OAuthController oauth, CasdoorUserClient casdoor) {
        this.settings = settings;
        this.oauth = oauth;
        this.casdoor = casdoor;
    }

    @Operation(summary = "Which Google/Discord sign-in methods are linked to my account.")
    @GetMapping
    public Mono<Map<String, Object>> list(@AuthenticationPrincipal Jwt jwt, ServerWebExchange exchange) {
        String username = ProfileController.usernameOf(jwt);
        List<OAuthProvider> offered = settings.providersFor(OAuthController.host(exchange));
        return reactor.core.publisher.Flux.fromIterable(offered)
                .concatMap(p -> casdoor.linkOf(username, p.casdoorUserField())
                        .map(l -> Map.<String, Object>of("provider", p.id(),
                                "linked", l.map(v -> !v.isBlank()).orElse(false))))
                .collectList()
                .map(methods -> {
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("methods", methods);
                    return out;
                });
    }

    @Operation(summary = "Add Google/Discord as a way to sign in: send the browser to the provider.")
    @GetMapping("/{provider}/start")
    public Mono<ResponseEntity<Void>> start(@PathVariable("provider") String provider,
                                            @AuthenticationPrincipal Jwt jwt, ServerWebExchange exchange) {
        // Reactive return type: the observation filter needs a Publisher (a plain ResponseEntity gave a 500).
        return Mono.defer(() -> {
            Optional<OAuthProvider> p = OAuthProvider.byId(provider);
            if (p.isEmpty()) {
                return Mono.error(ApiException.notFound("unknown provider"));
            }
            return Mono.just(oauth.startLink(p.get(), ProfileController.usernameOf(jwt), OAuthController.host(exchange)));
        });
    }

    @Operation(summary = "Turn a Google/Discord way of signing in off. The password stays.")
    @DeleteMapping("/{provider}")
    public Mono<Map<String, Object>> unlink(@PathVariable("provider") String provider,
                                            @AuthenticationPrincipal Jwt jwt) {
        Optional<OAuthProvider> p = OAuthProvider.byId(provider);
        if (p.isEmpty()) {
            return Mono.error(ApiException.notFound("unknown provider"));
        }
        return casdoor.unlinkUser(ProfileController.usernameOf(jwt), p.get().casdoorUserField())
                .thenReturn(Map.<String, Object>of("provider", p.get().id(), "linked", false));
    }
}

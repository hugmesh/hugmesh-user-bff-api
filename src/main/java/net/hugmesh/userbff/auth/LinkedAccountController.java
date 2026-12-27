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

import java.util.ArrayList;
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
 * so every account that can use the rest of the API should have one. The unlink still checks it
 * (hugmesh-generator#1669): turning off the last way to sign in is refused until the member sets a password, so an
 * account made before that flag existed, or one whose password was cleared, is never locked out.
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

    @Operation(summary = "Which Google/Discord sign-in methods are linked to my account, whether a password is set, "
            + "and which methods can be turned off without leaving no way to sign in.")
    @GetMapping
    public Mono<Map<String, Object>> list(@AuthenticationPrincipal Jwt jwt, ServerWebExchange exchange) {
        String username = ProfileController.usernameOf(jwt);
        List<OAuthProvider> offered = settings.providersFor(OAuthController.host(exchange));
        return casdoor.signInState(username, LINK_FIELDS).map(st -> describe(st, offered));
    }

    /** The list's body: each offered method, whether it is linked and can be turned off, and the password. */
    static Map<String, Object> describe(CasdoorUserClient.SignInState st, List<OAuthProvider> offered) {
        List<Map<String, Object>> methods = new ArrayList<>();
        for (OAuthProvider p : offered) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("provider", p.id());
            m.put("linked", st.linked(p.casdoorUserField()));
            m.put("canTurnOff", st.linked(p.casdoorUserField()) && hasAnotherWayIn(st, p, offered));
            methods.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("methods", methods);
        out.put("passwordSet", st.passwordSet());
        return out;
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

    @Operation(summary = "Turn a Google/Discord way of signing in off. Refused (409) when it is the last way to sign "
            + "in: the member sets a password first.")
    @DeleteMapping("/{provider}")
    public Mono<Map<String, Object>> unlink(@PathVariable("provider") String provider,
                                            @AuthenticationPrincipal Jwt jwt, ServerWebExchange exchange) {
        Optional<OAuthProvider> p = OAuthProvider.byId(provider);
        if (p.isEmpty()) {
            return Mono.error(ApiException.notFound("unknown provider"));
        }
        String username = ProfileController.usernameOf(jwt);
        List<OAuthProvider> offered = settings.providersFor(OAuthController.host(exchange));
        String field = p.get().casdoorUserField();
        // One read decides; a read that fails is an error, never "go ahead" (fail closed).
        return casdoor.signInState(username, LINK_FIELDS).flatMap(st -> {
            if (!st.linked(field)) {
                return Mono.just(Map.<String, Object>of("provider", p.get().id(), "linked", false));
            }
            if (!hasAnotherWayIn(st, p.get(), offered)) {
                return Mono.<Map<String, Object>>error(ApiException.conflict(LAST_WAY_IN));
            }
            return casdoor.unlinkUser(username, field)
                    .thenReturn(Map.<String, Object>of("provider", p.get().id(), "linked", false));
        });
    }

    /** Said when an unlink is refused; the UI shows its own words for the 409. */
    static final String LAST_WAY_IN =
            "this is your last way to sign in: set a password first, then turn it off";

    /** Every Casdoor field a provider link lives in (read once per call). */
    static final List<String> LINK_FIELDS =
            java.util.Arrays.stream(OAuthProvider.values()).map(OAuthProvider::casdoorUserField).toList();

    /**
     * Whether {@code st} keeps a way to sign in once {@code removing} is gone: a password, or another provider that
     * is linked AND offered on this host (a link the host does not offer cannot be used to sign in here).
     */
    static boolean hasAnotherWayIn(CasdoorUserClient.SignInState st, OAuthProvider removing,
                                   List<OAuthProvider> offered) {
        if (st.passwordSet()) {
            return true;
        }
        return offered.stream().anyMatch(o -> o != removing && st.linked(o.casdoorUserField()));
    }
}

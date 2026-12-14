package net.hugmesh.userbff.auth;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import net.hugmesh.userbff.profile.CasdoorUserClient;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;

/**
 * {@code GET /bff/login-options}: the ways the web login offers on this host, in the shape the
 * Studio's sign-in screen and the login page read (hugmesh-user-bff-api#87):
 *
 * <pre>{"providers": [{"id": "google"}, {"id": "discord"}], "registration": true}</pre>
 *
 * <ul>
 *   <li>{@code providers}: exactly what {@code GET /bff/oauth/providers} offers on the same
 *       host (enabled, the provider's client configured, listed for the host's domain, and the
 *       state cookie can be sealed), in {@link OAuthProvider} order. A button for one of them
 *       goes to {@code /bff/oauth/{id}/start}, which already runs the hand-off.</li>
 *   <li>{@code registration}: whether a first-time visitor can register through a listed
 *       provider. Sign-up here is user-bff's invite-gated leg (Casdoor sign-up stays off on the
 *       application), which creates the Casdoor account, so it is true only when a provider is
 *       listed and the Casdoor account client is configured. An invite is still required.</li>
 * </ul>
 *
 * <p>No authentication and no secrets: nothing here is more than the login page shows. A mesh
 * with nothing configured, or with sign-in dark, answers {@code {"providers": [],
 * "registration": false}}, never an error. Cacheable for a few seconds, since the answer only
 * changes when the BFF restarts with new settings.
 */
@Tag(name = "OAuth sign-in", description =
        "Google/Discord sign-in and invite-gated sign-up through Casdoor. Ships dark behind app.bff.oauth.enabled.")
@RestController
public class LoginOptionsController {

    /** How long a browser or the gateway may reuse the answer. */
    static final Duration MAX_AGE = Duration.ofSeconds(5);

    private final OAuthSettings settings;
    private final OAuthStateCodec codec;
    private final CasdoorUserClient casdoorUsers;

    public LoginOptionsController(OAuthSettings settings, OAuthStateCodec codec,
                                  CasdoorUserClient casdoorUsers) {
        this.settings = settings;
        this.codec = codec;
        this.casdoorUsers = casdoorUsers;
    }

    @Operation(summary = "The sign-in providers this host offers, and whether a first-time visitor can register through one.")
    @GetMapping("/bff/login-options")
    public ResponseEntity<Map<String, Object>> loginOptions(ServerWebExchange exchange) {
        List<Map<String, String>> providers = codec.available()
                ? settings.providersFor(OAuthController.host(exchange)).stream()
                        .map(p -> Map.of("id", p.id())).toList()
                : List.of();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("providers", providers);
        out.put("registration", !providers.isEmpty() && casdoorUsers.enabled());
        return ResponseEntity.ok().cacheControl(CacheControl.maxAge(MAX_AGE).cachePublic()).body(out);
    }
}

package net.hugmesh.userbff.prefstore;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;
import net.hugmesh.userbff.security.PrincipalDomain;
import net.hugmesh.userbff.web.ValidationPatterns;

import java.util.Map;

/**
 * The DURABLE per-user UI preferences endpoint. The compose surfaces (the
 * mastodon/matrix AI-poison toggle), the mastodon-ui appearance panel (theme, accent,
 * layout, density, media corners, font, text size, high contrast, reduced motion —
 * see {@code PreferencesService.AppearancePreferences} and
 * {@code UserPreferencesService.APPEARANCE_KEYS}), and other UI-wave toggles read the
 * resolved preference view here and persist a change — so a toggle/setting survives a
 * reload/device change instead of living only in the browser. The owner is ALWAYS the
 * JWT subject; a user can only ever read/write their OWN preferences in their OWN
 * brand. ROLE_USER floor + {@code @PreAuthorize} defence-in-depth; domain-scoped
 * (SUPERADMIN unscoped).
 *
 * <ul>
 *   <li>GET {@code /bff/user/preferences} — the caller's resolved preferences. Every
 *       stored value, PLUS the server default merged in for any unset preference that
 *       has one — currently only {@code media.poison.default} (mirrors the server
 *       {@code MediaPoisoningProperties.defaultMode}). The {@code mastodon.appearance.*}
 *       keys have no server-side opinion (the platform-wide fallback lives in the
 *       admin-bff {@code mastodon/appearance-default} endpoint) so they appear ONLY
 *       once the caller has explicitly set them.</li>
 *   <li>PUT {@code /bff/user/preferences} — upsert ONE durable preference
 *       ({@code {"key":..., "value":...}}), returning the resolved view. The key +
 *       value are validated (the AI-poison default must be a user-facing
 *       {@link MediaPoisonMode} token {@code off|low|medium|high} — the BFF-owned
 *       contract exported in the OpenAPI {@code MediaPoisonMode} schema; an
 *       appearance key must be one of its known TS-union values). An
 *       out-of-vocabulary value is a clean 400 and the stored value is untouched.</li>
 * </ul>
 *
 * <p>The read-only {@code GET /bff/user/media/capability} {@code defaultMode} (the
 * SERVER policy default) is untouched — this endpoint adds the per-USER durable
 * override on top of it.
 */
@Tag(name = "User preferences", description = "Durable per-user UI preferences "
        + "(owner = JWT subject, domain-scoped). Carries media.poison.default (the "
        + "per-user AI-cloak default; value vocabulary = the MediaPoisonMode schema, "
        + "off|low|medium|high, BFF-owned) and the mastodon.appearance.* keys (the "
        + "mastodon-ui appearance panel).")
@RestController
@RequestMapping("/bff/user/preferences")
@PreAuthorize("hasRole('USER')")
@Validated
public class UserPreferencesController {

    private final UserPreferencesService service;
    private final PrincipalDomain principalDomain;
    private final net.hugmesh.userbff.appearance.ThemePolicyGuard themeGuard;

    public UserPreferencesController(UserPreferencesService service, PrincipalDomain principalDomain,
                                     net.hugmesh.userbff.appearance.ThemePolicyGuard themeGuard) {
        this.service = service;
        this.principalDomain = principalDomain;
        this.themeGuard = themeGuard;
    }

    /** PUT body: upsert one durable preference (key + value), both bounded/validated.
     *  For {@code media.poison.default} the value must be a {@link MediaPoisonMode}
     *  token ({@code off|low|medium|high}); anything else is a 400. */
    // Distinct OpenAPI name: two nested records both called PreferenceUpsert collapsed into ONE
    // components schema, so one endpoint's generated client type described the other's body.
    @Schema(name = "UserPreferenceUpsert")
    public record PreferenceUpsert(
            @NotBlank
            @Size(max = 128)
            @Pattern(regexp = ValidationPatterns.PREF_STORE_KEY,
                    message = "key must be a dotted alnum/hyphen token")
            String key,
            @Size(max = 1024)
            String value) {}

    @Operation(summary = "My durable preferences (server defaults merged in for unset keys).")
    @GetMapping
    public Mono<Map<String, String>> get(@AuthenticationPrincipal Jwt jwt) {
        return service.get(jwt.getSubject(), principalDomain.forScope(jwt));
    }

    @Operation(summary = "Upsert one of my durable preferences (returns the resolved view).")
    @PutMapping
    public Mono<Map<String, String>> put(@AuthenticationPrincipal Jwt jwt,
                                         org.springframework.security.core.Authentication auth,
                                         @RequestBody
                                         @jakarta.validation.Valid PreferenceUpsert body) {
        Mono<Map<String, String>> save =
                service.put(jwt.getSubject(), body.key(), body.value(), principalDomain.forScope(jwt));
        // The theme is governed by the domain's theme policy (hugmesh-generator#1583): a forced theme or
        // an allowed set is enforced HERE, not only in the picker, so a hand-made request cannot bypass it.
        // Clearing the pick (an empty value) is always allowed: it only hands the choice back to the domain.
        String picked = body.value() == null ? "" : body.value().trim();
        if (UserPreferencesService.isThemeKey(body.key()) && !picked.isEmpty()) {
            return themeGuard.require(jwt, auth.getAuthorities(), picked).then(save);
        }
        return save;
    }
}

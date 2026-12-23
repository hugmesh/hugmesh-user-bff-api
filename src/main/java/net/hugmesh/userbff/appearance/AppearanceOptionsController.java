package net.hugmesh.userbff.appearance;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import net.hugmesh.userbff.auth.AdminBffInternalClient.ThemeResolution;
import net.hugmesh.userbff.prefstore.UserPreferencesService;
import net.hugmesh.userbff.security.PrincipalDomain;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * What the Profile theme picker should offer this member (hugmesh-generator#1583): the theme they get,
 * whether it is forced, and the set they may choose from. The same answer the save is checked against,
 * so the picker never offers what the server would refuse.
 */
@Tag(name = "Appearance", description = "The theme options this member may choose from.")
@RestController
@RequestMapping("/bff/user/appearance")
@PreAuthorize("hasRole('USER')")
public class AppearanceOptionsController {

    private final ThemePolicyGuard guard;
    private final UserPreferencesService preferences;
    private final PrincipalDomain principalDomain;

    public AppearanceOptionsController(ThemePolicyGuard guard, UserPreferencesService preferences,
                                       PrincipalDomain principalDomain) {
        this.guard = guard;
        this.preferences = preferences;
        this.principalDomain = principalDomain;
    }

    @Operation(summary = "My theme options", operationId = "appearanceOptions")
    @GetMapping("/options")
    public Mono<ThemeResolution> options(@AuthenticationPrincipal Jwt jwt, Authentication auth) {
        // The member's own saved pick goes in, so the answer is the EFFECTIVE theme (a forced rule still
        // wins, a pick the policy no longer allows falls back to the domain's default).
        return preferences.get(jwt.getSubject(), principalDomain.forScope(jwt))
                .map(prefs -> prefs.getOrDefault(UserPreferencesService.UNIVERSAL_THEME, ""))
                .flatMap(pick -> guard.resolve(jwt, auth.getAuthorities(), pick.isBlank() ? null : pick));
    }
}

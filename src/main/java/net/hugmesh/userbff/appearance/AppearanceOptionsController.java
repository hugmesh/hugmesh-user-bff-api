package net.hugmesh.userbff.appearance;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import net.hugmesh.userbff.auth.AdminBffInternalClient.ThemeResolution;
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

    public AppearanceOptionsController(ThemePolicyGuard guard) {
        this.guard = guard;
    }

    @Operation(summary = "My theme options", operationId = "appearanceOptions")
    @GetMapping("/options")
    public Mono<ThemeResolution> options(@AuthenticationPrincipal Jwt jwt, Authentication auth) {
        return guard.resolve(jwt, auth.getAuthorities(), null);
    }
}

package net.hugmesh.userbff.discord;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.constraints.Pattern;
import java.util.List;
import java.util.Map;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.directory.DirectoryRateLimiter;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/** The Discord side of the chat's member list, and which mesh account belongs to which Discord account. */
@RestController
@RequestMapping("/bff/user/discord")
@Validated
public class DiscordPeopleController {

    private final DiscordPeopleService service;
    private final DirectoryRateLimiter limiter;

    public DiscordPeopleController(DiscordPeopleService service, DirectoryRateLimiter limiter) {
        this.service = service;
        this.limiter = limiter;
    }

    @PreAuthorize("hasRole('MATRIX')")
    @Operation(summary = "Who on Discord can read the channel behind a chat room, for someone in the room. 404 when the "
            + "room has no channel. A person's mesh account is named only for moderators, or when they chose to show it.")
    @GetMapping("/room-people")
    public Mono<ResponseEntity<Map<String, Object>>> roomPeople(@AuthenticationPrincipal Jwt jwt,
            @RequestParam @Pattern(regexp = "![^\\s]{1,254}") String room) {
        if (!limiter.tryAcquire(jwt.getSubject())) {
            return Mono.error(new ApiException(HttpStatus.TOO_MANY_REQUESTS, "too many lookups"));
        }
        return service.roomPeople(room, jwt).map(ResponseEntity::ok).defaultIfEmpty(ResponseEntity.notFound().build());
    }

    @PreAuthorize("hasAnyRole('MOD','ADMIN','SUPERADMIN')")
    @Operation(summary = "Every mesh account in the caller's domain with a linked Discord account (moderators).")
    @GetMapping("/accounts")
    public Mono<List<DiscordPeopleService.Account>> accounts(@AuthenticationPrincipal Jwt jwt) {
        return service.accounts(jwt);
    }
}

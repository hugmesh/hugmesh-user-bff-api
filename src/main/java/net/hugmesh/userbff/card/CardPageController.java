package net.hugmesh.userbff.card;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.regex.Pattern;
import net.hugmesh.commons.web.ApiException;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Which card the member shows at their own address: their profile card (the default), or one of their
 * published cards, rendered to sanitised HTML by their own browser and kept here. The caller is always
 * the JWT subject; the page is served by {@link CardController} under a no-script, sandboxed policy.
 */
@Tag(name = "Cards", description = "Choose what your own card address shows: your profile card or a published card.")
@RestController
@RequestMapping("/bff/user/card-page")
@PreAuthorize("hasRole('USER')")
public class CardPageController {

    static final int MAX_HTML = 200_000;
    private static final Pattern SLUG = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");
    /** Active content has no business in a card; refuse it outright rather than rely on the policy alone. */
    private static final Pattern ACTIVE = Pattern.compile(
            "<\\s*(script|iframe|object|embed|base|meta|link|form)\\b|javascript\\s*:|\\son[a-z]+\\s*=",
            Pattern.CASE_INSENSITIVE);

    public record Choice(String slug, String html) {
    }

    public record Current(String slug) {
    }

    private final CardPageStore store;

    public CardPageController(CardPageStore store) {
        this.store = store;
    }

    @Operation(summary = "Which card is shown at my address (slug null = my profile card).", operationId = "cardPageGet")
    @GetMapping
    public Mono<Current> current(@AuthenticationPrincipal Jwt jwt) {
        return store.find(jwt.getSubject()).map(p -> new Current(p.slug())).defaultIfEmpty(new Current(null));
    }

    @Operation(summary = "Show this published card at my address.", operationId = "cardPagePut")
    @PutMapping
    public Mono<Current> choose(@AuthenticationPrincipal Jwt jwt, @RequestBody Choice choice) {
        String slug = choice == null || choice.slug() == null ? "" : choice.slug().trim();
        String html = choice == null || choice.html() == null ? "" : choice.html();
        if (!SLUG.matcher(slug).matches()) {
            return Mono.error(ApiException.badRequest("slug must be 1-64 letters, digits, dots, hyphens or underscores"));
        }
        if (html.isBlank() || html.length() > MAX_HTML) {
            return Mono.error(ApiException.badRequest("html must be between 1 and " + MAX_HTML + " characters"));
        }
        if (ACTIVE.matcher(html).find()) {
            return Mono.error(ApiException.badRequest("a card page cannot contain scripts, frames, forms or event handlers"));
        }
        return store.put(jwt.getSubject(), slug, html)
                .thenReturn(new Current(slug));
    }

    @Operation(summary = "Show my profile card at my address again.", operationId = "cardPageDelete")
    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> clear(@AuthenticationPrincipal Jwt jwt) {
        return store.delete(jwt.getSubject()).then();
    }
}

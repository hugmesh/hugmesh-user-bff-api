package net.hugmesh.userbff.client;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import net.hugmesh.userbff.auth.CanonicalIdentityResolver;
import net.hugmesh.userbff.hsproxy.ServiceTokenBroker;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;

/**
 * Browser-based sign-in for a person's OWN Mastodon app (Tusky, Ivory, ...).
 *
 * <p>A native Mastodon client registers itself, then opens {@code /oauth/authorize} in the user's browser. Mastodon
 * answers a browser with no Mastodon session by sending it to its sign-in page, and a person who came in through the
 * platform's single sign-on has no Mastodon password to type. The front door routes that sign-in page here instead.
 * This endpoint checks, from the platform session, who the person is and that they were GRANTED the right to connect
 * their own client ({@code ROLE_MASTODON_EXTERNAL_CLIENT}; moderators and admins already hold the right), then signs
 * that one account in to Mastodon and hands the browser Mastodon's own session cookie and the page to continue to
 * (the authorize screen, with Mastodon's own consent). The code and token exchange then run between the app and
 * Mastodon, unchanged.
 *
 * <p>Only Mastodon's own cookies are forwarded to Mastodon; the platform session never leaves this service.
 */
@Tag(name = "Mastodon web sign-in",
        description = "Signs the caller in to Mastodon's web session so their own app can finish OAuth in the browser.")
@RestController
@RequestMapping("/bff/user/mastodon")
public class MastodonWebSignInController {

    /** The cookie names Mastodon (Rails) uses for its web session; nothing else is forwarded. */
    static final List<String> MASTODON_COOKIES = List.of("_session_id", "_mastodon_session");

    private final ServiceTokenBroker broker;
    private final CanonicalIdentityResolver identity;

    public MastodonWebSignInController(ServiceTokenBroker broker, CanonicalIdentityResolver identity) {
        this.broker = broker;
        this.identity = identity;
    }

    @Operation(summary = "Sign the caller in to Mastodon's web session (their own app's browser OAuth). "
            + "Requires the Mastodon external-client right (or moderator/admin).")
    @PreAuthorize("hasAnyRole('MASTODON_EXTERNAL_CLIENT','MOD','ADMIN','SUPERADMIN')")
    @GetMapping("/web-sign-in")
    public Mono<ResponseEntity<Void>> webSignIn(@AuthenticationPrincipal Jwt jwt, ServerWebExchange exchange) {
        List<String> mastodonCookies = new ArrayList<>();
        for (List<HttpCookie> cookies : exchange.getRequest().getCookies().values()) {
            for (HttpCookie c : cookies) {
                if (MASTODON_COOKIES.contains(c.getName())) {
                    mastodonCookies.add(c.getName() + "=" + c.getValue());
                }
            }
        }
        return identity.mastodonLocalpart(jwt)
                .flatMap(localpart -> broker.mastodonWebSignIn(localpart, mastodonCookies)
                        // First time here: the person has never opened Mastodon on the site, so there is no account to sign
                        // in to. Create it the way the site does (the broker's mint registers it), then sign in once more.
                        .onErrorResume(e -> e instanceof ResponseStatusException r
                                        && r.getStatusCode().value() == HttpStatus.CONFLICT.value(),
                                e -> broker.mintMastodon(jwt.getSubject(), localpart)
                                        .then(Mono.defer(() -> broker.mastodonWebSignIn(localpart, mastodonCookies)))))
                .map(result -> {
                    ResponseEntity.BodyBuilder b = ResponseEntity.status(HttpStatus.FOUND)
                            .header(HttpHeaders.LOCATION, result.redirectPath())
                            .header(HttpHeaders.CACHE_CONTROL, "no-store");
                    result.setCookies().forEach(c -> b.header(HttpHeaders.SET_COOKIE, c));
                    return b.<Void>build();
                })
                .onErrorMap(e -> e instanceof ResponseStatusException ? e
                        : new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Mastodon sign-in failed", e));
    }

    /**
     * A person who may not connect their own client lands here in a BROWSER (Mastodon sent their app's sign-in to it),
     * so the refusal says what happened and who can change it instead of leaving an empty 403 page.
     */
    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<String> failed(ResponseStatusException e) {
        boolean conflict = e.getStatusCode().value() == HttpStatus.CONFLICT.value();
        String what = conflict
                ? "Your Mastodon account could not be signed in to. It may have been created some other way, so ask an administrator."
                : "Mastodon is not answering right now. Try the app's sign-in again in a minute.";
        String page = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Connecting your own Mastodon app</title>"
                + "<body style=\"font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem\">"
                + "<h1>We could not finish connecting your Mastodon app</h1><p>" + what + "</p>"
                + "<p><a href=\"/\">Back to the site</a></p></body></html>";
        return ResponseEntity.status(e.getStatusCode()).contentType(MediaType.TEXT_HTML)
                .header(HttpHeaders.CACHE_CONTROL, "no-store").body(page);
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<String> notGranted(AccessDeniedException e) {
        String page = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Connecting your own Mastodon app</title>"
                + "<body style=\"font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem\">"
                + "<h1>Your account can't connect its own Mastodon app yet</h1>"
                + "<p>Connecting an app such as Tusky or Ivory needs a right that an administrator or moderator grants. "
                + "Ask them to give your account the Mastodon external-client right, then open the app's sign-in again.</p>"
                + "<p><a href=\"/\">Back to the site</a></p></body></html>";
        return ResponseEntity.status(HttpStatus.FORBIDDEN).contentType(MediaType.TEXT_HTML)
                .header(HttpHeaders.CACHE_CONTROL, "no-store").body(page);
    }
}

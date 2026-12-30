package net.hugmesh.userbff.card;

import java.util.Locale;
import net.hugmesh.userbff.profile.UserProfile;
import net.hugmesh.userbff.profile.UserProfileRepository;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;
import reactor.core.publisher.Mono;

/**
 * A person's card, served at {@code <name>.<domain>}. Who can see it is the owner's own choice on the profile page:
 * <ul>
 *   <li><b>Public</b> (visibility public): anyone on the internet sees the card.</li>
 *   <li><b>Mesh members</b> (visibility internal): a stranger sees only "members only" and a link to sign in on the
 *       main site; the card itself is served by {@code /bff/user/card/{name}}, which needs a session. The session
 *       cookie belongs to the main host, so the card cannot be served on the subdomain for a signed-in visitor.</li>
 *   <li>Not found, or the owner has not switched the subdomain on: the same plain 404, so the page does not reveal
 *       whether a name exists.</li>
 * </ul>
 * Only name, pronouns and time zone are shown; everything is HTML-escaped and the page carries a no-script CSP.
 */
@RestController
@RequestMapping("/bff/user/card")
public class CardController {

    private static final String CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";
    private static final int MIN_LABELS = 3;

    private final UserProfileRepository profiles;

    public CardController(UserProfileRepository profiles) {
        this.profiles = profiles;
    }

    /** The vanity host: the gateway forwards the visitor's Host (first label = the name). */
    @GetMapping(value = "/by-host", produces = MediaType.TEXT_HTML_VALUE)
    public Mono<ResponseEntity<String>> byHost(
            @RequestHeader(value = "X-Forwarded-Host", required = false) String forwardedHost,
            @RequestHeader(value = HttpHeaders.HOST, required = false) String host,
            @RequestHeader(value = "X-Forwarded-Proto", required = false) String proto,
            org.springframework.http.server.reactive.ServerHttpRequest request) {
        // With forward-headers-strategy=framework (how every deployment runs) the server consumes
        // X-Forwarded-Host: the header is gone and the visitor's host lives only in the request URI,
        // while the Host header still names the gateway hop. Reading the headers alone made every
        // vanity subdomain a 404. Prefer a surviving X-Forwarded-Host, then the URI host, then Host.
        String uriHost = request.getURI().getHost();
        String h = hostOnly(forwardedHost != null && !forwardedHost.isBlank() ? forwardedHost
                : uriHost != null && !uriHost.isBlank() ? uriHost : host);
        String[] labels = h.split("\\.");
        if (labels.length < MIN_LABELS) {
            return Mono.just(notFound());
        }
        String apex = h.substring(labels[0].length() + 1);
        String scheme = "http".equalsIgnoreCase(proto) ? "http" : "https";
        return profiles.findByVanityLabel(labels[0])
                .map(p -> visitor(p, scheme + "://" + apex))
                .defaultIfEmpty(notFound());
    }

    /** A signed-in member's view of anyone's card (public or mesh-only). */
    @GetMapping(value = "/{name}", produces = MediaType.TEXT_HTML_VALUE)
    public Mono<ResponseEntity<String>> forMember(@PathVariable("name") String name) {
        return profiles.findByVanityLabel(name.toLowerCase(Locale.ROOT))
                .map(p -> page(HttpStatus.OK, cardHtml(p, "Mesh members and the public")))
                .defaultIfEmpty(notFound());
    }

    private ResponseEntity<String> visitor(UserProfile p, String siteBase) {
        if ("public".equals(p.visibility())) {
            return page(HttpStatus.OK, cardHtml(p, "Public"));
        }
        String link = siteBase + "/bff/user/card/" + p.vanityUsername();
        String body = "<h1>" + esc(name(p)) + "</h1><p>This card is for mesh members only.</p>"
                + "<p><a href=\"" + esc(link) + "\">Sign in to view it</a></p>";
        return page(HttpStatus.OK, shell(name(p), body));
    }

    private static String cardHtml(UserProfile p, String audience) {
        return shell(name(p), "<h1>" + esc(name(p)) + "</h1><p class=\"u\">@" + esc(p.vanityUsername()) + "</p>"
                + row("Pronouns", p.pronouns()) + row("Time zone", p.timezone())
                + "<p class=\"a\">Visible to: " + esc(audience) + "</p>");
    }

    private static String row(String label, String value) {
        return value == null || value.isBlank() ? "" : "<p><b>" + label + ":</b> " + esc(value) + "</p>";
    }

    private static String name(UserProfile p) {
        String d = p.displayName();
        return d == null || d.isBlank() ? p.vanityUsername() : d;
    }

    private static String hostOnly(String raw) {
        if (raw == null) {
            return "";
        }
        String first = raw.split(",")[0].trim().toLowerCase(Locale.ROOT);
        int colon = first.lastIndexOf(':');
        return colon > 0 && first.indexOf(']') < 0 ? first.substring(0, colon) : first;
    }

    private static ResponseEntity<String> notFound() {
        return page(HttpStatus.NOT_FOUND, shell("Not found", "<h1>Nothing here</h1><p>There is no card at this address.</p>"));
    }

    private static ResponseEntity<String> page(HttpStatus status, String html) {
        return ResponseEntity.status(status).contentType(MediaType.TEXT_HTML)
                .cacheControl(CacheControl.noStore()).header("Content-Security-Policy", CSP)
                .header("X-Content-Type-Options", "nosniff").header("Referrer-Policy", "no-referrer").body(html);
    }

    private static String shell(String title, String body) {
        return "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + esc(title) + "</title><style>body{font:16px system-ui;max-width:32rem;margin:12vh auto;padding:0 1rem}"
                + ".u{color:#555}.a{color:#555;font-size:.85rem;margin-top:2rem}</style><body>" + body + "</body></html>";
    }

    private static String esc(String s) {
        return HtmlUtils.htmlEscape(s == null ? "" : s);
    }
}

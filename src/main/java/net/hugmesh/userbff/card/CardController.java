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
        String body = "<main class=\"card\"><div class=\"av\" aria-hidden=\"true\">" + esc(initial(name(p))) + "</div>"
                + "<h1>" + esc(name(p)) + "</h1><p class=\"u\">This card is for mesh members only.</p>"
                + "<p><a class=\"btn\" href=\"" + esc(link) + "\">Sign in to view it</a></p></main>";
        return page(HttpStatus.OK, shell(name(p), body));
    }

    private static String cardHtml(UserProfile p, String audience) {
        String name = name(p);
        return shell(name, "<main class=\"card\"><div class=\"av\" aria-hidden=\"true\">" + esc(initial(name)) + "</div>"
                + "<h1>" + esc(name) + "</h1><p class=\"u\">@" + esc(p.vanityUsername()) + "</p>"
                + "<dl>" + row("Pronouns", p.pronouns()) + row("Time zone", p.timezone()) + "</dl>"
                + "<p class=\"a\"><span class=\"pill\">Visible to: " + esc(audience) + "</span></p></main>");
    }

    private static String row(String label, String value) {
        return value == null || value.isBlank() ? "" : "<div class=\"r\"><dt>" + label + "</dt><dd>" + esc(value) + "</dd></div>";
    }

    private static String initial(String name) {
        String n = name == null ? "" : name.strip();
        return n.isEmpty() ? "?" : new String(Character.toChars(Character.toUpperCase(n.codePointAt(0))));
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
        return page(HttpStatus.NOT_FOUND, shell("Not found", "<main class=\"card\"><div class=\"av\" aria-hidden=\"true\">?</div><h1>Nothing here</h1><p class=\"u\">There is no card at this address.</p></main>"));
    }

    private static ResponseEntity<String> page(HttpStatus status, String html) {
        return ResponseEntity.status(status).contentType(MediaType.TEXT_HTML)
                .cacheControl(CacheControl.noStore()).header("Content-Security-Policy", CSP)
                .header("X-Content-Type-Options", "nosniff").header("Referrer-Policy", "no-referrer").body(html);
    }

/** The HugMesh palette (the --hug-* tokens every page shares), light variant for visitors who ask for it. */
    private static final String STYLE = ":root{color-scheme:dark light;--bg0:#0a0a12;--bg1:#12121e;--bd:#1e1e32;--tx:#e8e8f0;--mu:#a8acc4;--ac:#7c4dff;--as:#b388ff;--on:#fff}"
            + "@media(prefers-color-scheme:light){:root{--bg0:#f4f3fb;--bg1:#fff;--bd:#dcd9ee;--tx:#1a1a2e;--mu:#555a75;--as:#5b34d6}}"
            + "*{box-sizing:border-box}html{background:var(--bg0)}"
            + "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem;color:var(--tx);"
            + "font:16px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;"
            + "background:radial-gradient(60rem 30rem at 50% -10%,rgba(124,77,255,.28),transparent 70%),var(--bg0)}"
            + ".card{width:min(26rem,100%);text-align:center;padding:2.25rem 1.75rem;background:var(--bg1);border:1px solid var(--bd);"
            + "border-radius:1.25rem;box-shadow:0 1.25rem 3rem rgba(0,0,0,.35);animation:rise .35s ease-out both;"
            + "transition:transform .2s ease,border-color .2s ease,box-shadow .2s ease}"
            + ".card:hover{transform:translateY(-3px);border-color:var(--ac);box-shadow:0 1.5rem 3.5rem rgba(124,77,255,.28)}"
            + ".av{width:5.5rem;height:5.5rem;margin:0 auto 1rem;border-radius:50%;display:grid;place-items:center;font-size:2.4rem;font-weight:700;"
            + "color:var(--on);background:linear-gradient(135deg,var(--ac),#e040fb);box-shadow:0 0 0 4px var(--bg1),0 0 0 6px var(--ac)}"
            + "h1{margin:.25rem 0 0;font-size:1.6rem;line-height:1.2;overflow-wrap:anywhere}"
            + ".u{margin:.25rem 0 0;color:var(--mu)}"
            + "dl{margin:1.5rem 0 0;display:grid;gap:.5rem;text-align:left}"
            + ".r{display:flex;justify-content:space-between;gap:1rem;padding:.65rem .9rem;border:1px solid var(--bd);border-radius:.75rem;"
            + "transition:background .15s ease,border-color .15s ease}.r:hover{border-color:var(--ac);background:rgba(124,77,255,.1)}"
            + "dt{color:var(--mu)}dd{margin:0;font-weight:600;text-align:right;overflow-wrap:anywhere}"
            + ".a{margin:1.5rem 0 0}.pill{display:inline-block;padding:.25rem .75rem;border-radius:999px;border:1px solid var(--bd);font-size:.8rem;color:var(--as)}"
            + ".btn{display:inline-block;margin-top:1.25rem;padding:.7rem 1.4rem;border-radius:.75rem;background:var(--ac);color:var(--on);"
            + "font-weight:600;text-decoration:none;transition:transform .15s ease,box-shadow .15s ease,filter .15s ease}"
            + ".btn:hover{transform:translateY(-2px);filter:brightness(1.1);box-shadow:0 .5rem 1.25rem rgba(124,77,255,.45)}"
            + ".btn:focus-visible{outline:3px solid var(--as);outline-offset:3px}"
            + "@keyframes rise{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}"
            + "@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}";

    private static String shell(String title, String body) {
        return "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + esc(title) + "</title><style>" + STYLE + "</style><body>" + body + "</body></html>";
    }

    private static String esc(String s) {
        return HtmlUtils.htmlEscape(s == null ? "" : s);
    }
}

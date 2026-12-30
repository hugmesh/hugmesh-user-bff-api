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
    private final net.hugmesh.userbff.prefstore.UserPreferencesService preferences;
    private final CardPageStore pages;

    @org.springframework.beans.factory.annotation.Autowired
    public CardController(UserProfileRepository profiles, net.hugmesh.userbff.prefstore.UserPreferencesService preferences,
                          CardPageStore pages) {
        this.profiles = profiles;
        this.preferences = preferences;
        this.pages = pages;
    }

    /** Without preferences every card has the default look. */
    CardController(UserProfileRepository profiles) {
        this(profiles, null, null);
    }

    CardController(UserProfileRepository profiles, net.hugmesh.userbff.prefstore.UserPreferencesService preferences) {
        this(profiles, preferences, null);
    }

    /** The look the card's owner chose: their card theme, else their own theme, else the default. */
    private Mono<CardThemes.Look> lookOf(UserProfile p) {
        if (preferences == null || p.userId() == null) {
            return Mono.just(CardThemes.DEFAULT);
        }
        return preferences.get(p.userId(), null)
                .map(prefs -> {
                    String own = prefs.getOrDefault(net.hugmesh.userbff.prefstore.UserPreferencesService.CARD_THEME, "");
                    String id = own == null || own.isBlank()
                            ? prefs.getOrDefault(net.hugmesh.userbff.prefstore.UserPreferencesService.UNIVERSAL_THEME, "") : own;
                    return CardThemes.of(id);
                })
                .onErrorReturn(CardThemes.DEFAULT)
                .defaultIfEmpty(CardThemes.DEFAULT);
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
                .flatMap(p -> lookOf(p).flatMap(look -> visitor(p, scheme + "://" + apex, look)))
                .defaultIfEmpty(notFound());
    }

    /** A signed-in member's view of anyone's card (public or mesh-only). */
    @GetMapping(value = "/{name}", produces = MediaType.TEXT_HTML_VALUE)
    public Mono<ResponseEntity<String>> forMember(@PathVariable("name") String name) {
        return profiles.findByVanityLabel(name.toLowerCase(Locale.ROOT))
                .flatMap(p -> lookOf(p).flatMap(look -> shown(p, "Mesh members and the public", look)))
                .defaultIfEmpty(notFound());
    }

    private Mono<ResponseEntity<String>> visitor(UserProfile p, String siteBase, CardThemes.Look look) {
        if ("public".equals(p.visibility())) {
            return shown(p, "Public", look);
        }
        String link = siteBase + "/bff/user/card/" + p.vanityUsername();
        String body = "<main class=\"card\"><div class=\"av\" aria-hidden=\"true\">" + esc(initial(name(p))) + "</div>"
                + "<h1>" + esc(name(p)) + "</h1><p class=\"u\">This card is for mesh members only.</p>"
                + "<p><a class=\"btn\" href=\"" + esc(link) + "\">Sign in to view it</a></p></main>";
        return Mono.just(page(HttpStatus.OK, shell(name(p), body, look)));
    }

    /** What the address shows to someone allowed to see it: the card the member chose, else their profile card. */
    private Mono<ResponseEntity<String>> shown(UserProfile p, String audience, CardThemes.Look look) {
        Mono<CardPageStore.Page> chosen = pages == null || p.userId() == null ? Mono.empty()
                : pages.find(p.userId()).onErrorResume(e -> Mono.empty());
        return chosen
                .map(c -> publishedPage(p, c.html(), look))
                .defaultIfEmpty(page(HttpStatus.OK, cardHtml(p, audience, look)));
    }

    /**
     * A published card: the member's own sanitised markup inside our frame. It is untrusted for all that, so the
     * page carries a policy with no script of any kind and a sandbox (no scripts, no forms, a throwaway origin).
     */
    private static ResponseEntity<String> publishedPage(UserProfile p, String html, CardThemes.Look look) {
        String body = "<main class=\"pub\">" + html + "</main>";
        return ResponseEntity.status(HttpStatus.OK).contentType(MediaType.TEXT_HTML)
                .cacheControl(CacheControl.noStore())
                .header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; "
                        + "font-src data:; base-uri 'none'; form-action 'none'; sandbox allow-popups")
                .header("X-Content-Type-Options", "nosniff").header("Referrer-Policy", "no-referrer")
                .body(shell(name(p), body, look));
    }

    private static String cardHtml(UserProfile p, String audience, CardThemes.Look look) {
        String name = name(p);
        return shell(name, "<main class=\"card\"><div class=\"av\" aria-hidden=\"true\">" + esc(initial(name)) + "</div>"
                + "<h1>" + esc(name) + "</h1><p class=\"u\">@" + esc(p.vanityUsername()) + "</p>"
                + "<dl>" + row("Pronouns", p.pronouns()) + row("Time zone", p.timezone()) + "</dl>"
                + "<p class=\"a\"><span class=\"pill\">Visible to: " + esc(audience) + "</span></p></main>", look);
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
        return page(HttpStatus.NOT_FOUND, shell("Not found", "<main class=\"card\"><div class=\"av\" aria-hidden=\"true\">?</div><h1>Nothing here</h1><p class=\"u\">There is no card at this address.</p></main>", CardThemes.DEFAULT));
    }

    private static ResponseEntity<String> page(HttpStatus status, String html) {
        return ResponseEntity.status(status).contentType(MediaType.TEXT_HTML)
                .cacheControl(CacheControl.noStore()).header("Content-Security-Policy", CSP)
                .header("X-Content-Type-Options", "nosniff").header("Referrer-Policy", "no-referrer").body(html);
    }

    /** The HugMesh palette (the --hug-* tokens every page shares), light variant for visitors who ask for it. */
    private static final String LIGHT_VARS =
            ":root{--bg0:#f4f3fb;--bg1:#fff;--bd:#dcd9ee;--tx:#1a1a2e;--mu:#555a75;--as:color-mix(in srgb,var(--ac) 70%,#000)}";
    /** A light theme asks for the light ramp whatever the visitor's own setting is. */
    private static final String LIGHT = LIGHT_VARS.replace(":root{", "html.lt{") + "html.lt{color-scheme:light}";

    private static final String STYLE = ":root{color-scheme:dark light;--bg0:#0a0a12;--bg1:#12121e;--bd:#1e1e32;--tx:#e8e8f0;--mu:#a8acc4;--as:color-mix(in srgb,var(--ac) 55%,#fff)}"
            + "@media(prefers-color-scheme:light){" + LIGHT_VARS + "}"
            + "*{box-sizing:border-box}html{background:var(--bg0)}"
            + ".pub{width:min(46rem,100%);padding:1.5rem;background:var(--bg1);border:1px solid var(--bd);border-radius:1.25rem;"
            + "box-shadow:0 1.25rem 3rem rgba(0,0,0,.35);overflow-wrap:anywhere}.pub img{max-width:100%;height:auto}"
            + ".pub a{color:var(--as)}"
            + "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem;color:var(--tx);"
            + "font:16px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;"
            + "background:radial-gradient(60rem 30rem at 50% -10%,color-mix(in srgb,var(--ac) 30%,transparent),transparent 70%),var(--bg0)}"
            + ".card{width:min(26rem,100%);text-align:center;padding:2.25rem 1.75rem;background:var(--bg1);border:1px solid var(--bd);"
            + "border-radius:1.25rem;box-shadow:0 1.25rem 3rem rgba(0,0,0,.35);animation:rise .35s ease-out both;"
            + "transition:transform .2s ease,border-color .2s ease,box-shadow .2s ease}"
            + ".card:hover{transform:translateY(-3px);border-color:var(--ac);box-shadow:0 1.5rem 3.5rem color-mix(in srgb,var(--ac) 30%,transparent)}"
            + ".av{width:5.5rem;height:5.5rem;margin:0 auto 1rem;border-radius:50%;display:grid;place-items:center;font-size:2.4rem;font-weight:700;"
            + "color:var(--on);background:linear-gradient(135deg,var(--ac),var(--ac2));box-shadow:0 0 0 4px var(--bg1),0 0 0 6px var(--ac)}"
            + "h1{margin:.25rem 0 0;font-size:1.6rem;line-height:1.2;overflow-wrap:anywhere}"
            + ".u{margin:.25rem 0 0;color:var(--mu)}"
            + "dl{margin:1.5rem 0 0;display:grid;gap:.5rem;text-align:left}"
            + ".r{display:flex;justify-content:space-between;gap:1rem;padding:.65rem .9rem;border:1px solid var(--bd);border-radius:.75rem;"
            + "transition:background .15s ease,border-color .15s ease}.r:hover{border-color:var(--ac);background:color-mix(in srgb,var(--ac) 12%,transparent)}"
            + "dt{color:var(--mu)}dd{margin:0;font-weight:600;text-align:right;overflow-wrap:anywhere}"
            + ".a{margin:1.5rem 0 0}.pill{display:inline-block;padding:.25rem .75rem;border-radius:999px;border:1px solid var(--bd);font-size:.8rem;color:var(--as)}"
            + ".btn{display:inline-block;margin-top:1.25rem;padding:.7rem 1.4rem;border-radius:.75rem;background:var(--ac);color:var(--on);"
            + "font-weight:600;text-decoration:none;transition:transform .15s ease,box-shadow .15s ease,filter .15s ease}"
            + ".btn:hover{transform:translateY(-2px);filter:brightness(1.1);box-shadow:0 .5rem 1.25rem color-mix(in srgb,var(--ac) 45%,transparent)}"
            + ".btn:focus-visible{outline:3px solid var(--as);outline-offset:3px}"
            + "@keyframes rise{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}"
            + "@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}";

    /** The page: the shared palette, with the owner's two accent colours (strict #rrggbb only) and, for a light theme, the light ramp. */
    private static String shell(String title, String body, CardThemes.Look look) {
        String colours = ":root{--ac:" + look.primary() + ";--ac2:" + look.secondary() + ";--on:" + onColour(look.primary()) + "}";
        return "<!doctype html><html lang=\"en\"" + (look.light() ? " class=\"lt\"" : "") + "><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + esc(title) + "</title><style>" + STYLE + colours + (look.light() ? LIGHT : "") + "</style><body>" + body + "</body></html>";
    }

    /** White or near-black, whichever reads better on the accent. */
    private static String onColour(String hex) {
        int r = Integer.parseInt(hex.substring(1, 3), 16);
        int g = Integer.parseInt(hex.substring(3, 5), 16);
        int b = Integer.parseInt(hex.substring(5, 7), 16);
        return (0.2126 * r + 0.7152 * g + 0.0722 * b) > 150 ? "#14141f" : "#ffffff";
    }

    private static String esc(String s) {
        return HtmlUtils.htmlEscape(s == null ? "" : s);
    }
}

package net.hugmesh.userbff.matrixsso;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import net.hugmesh.userbff.auth.CanonicalIdentityResolver;
import net.hugmesh.userbff.hsproxy.ServiceTokenBroker;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.util.HtmlUtils;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.util.Set;

/**
 * The sign-in provider a person's OWN Matrix app (Element, FluffyChat, ...) uses, through the homeserver's
 * single-sign-on ({@code m.login.sso}).
 *
 * <p>tuwunel can delegate a login to an OpenID provider, but the platform has no browser-facing login page of its
 * own to delegate to (people sign in through the site, and the identity service is never exposed). This is that
 * page's stand-in, and it is also the ONE place the right to connect an own client is enforced: it issues a code
 * only to a person who is signed in on the site in this browser AND holds
 * {@code ROLE_MATRIX_EXTERNAL_CLIENT} (moderators and admins already hold the right). The homeserver trusts nothing
 * else, so there is no second path to a Matrix login that skips the check.
 *
 * <ul>
 *   <li>{@code GET authorize}: browser. Needs the site session; validates the client and the exact redirect URI;
 *       makes sure the person's Matrix account exists (the way the site creates it); redirects back with a code.</li>
 *   <li>{@code POST token}: homeserver to us. Client secret + PKCE verifier + the code; returns an access token.</li>
 *   <li>{@code GET userinfo}: homeserver to us. The access token; returns the Matrix localpart.</li>
 * </ul>
 * Ships dark: without {@code app.matrix-sso.enabled=true}, a client secret and a signing key, every endpoint
 * answers 503.
 */
@Tag(name = "Matrix SSO provider", description = "Sign-in for a person's own Matrix app, gated on the external-client right.")
@RestController
@RequestMapping("/bff/user/matrix-sso")
public class MatrixSsoController {

    static final Set<String> RIGHT = Set.of("ROLE_MATRIX_EXTERNAL_CLIENT", "ROLE_MOD", "ROLE_ADMIN", "ROLE_SUPERADMIN");

    private final MatrixSsoTokens tokens;
    private final ServiceTokenBroker broker;
    private final CanonicalIdentityResolver identity;
    private final boolean enabled;
    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;
    private final String publicUrl;
    private final String internalUrl;

    public MatrixSsoController(MatrixSsoTokens tokens, ServiceTokenBroker broker, CanonicalIdentityResolver identity,
                               @Value("${app.matrix-sso.enabled:false}") boolean enabled,
                               @Value("${app.matrix-sso.client-id:app-tuwunel}") String clientId,
                               @Value("${app.matrix-sso.client-secret:}") String clientSecret,
                               @Value("${app.matrix-sso.public-url:}") String publicUrl,
                               @Value("${app.matrix-sso.internal-url:http://hugmesh-user-bff-api:8080}") String internalUrl) {
        this.tokens = tokens;
        this.broker = broker;
        this.identity = identity;
        this.enabled = enabled;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        String base = publicUrl == null ? "" : publicUrl.trim().replaceAll("/+$", "");
        this.publicUrl = base;
        this.internalUrl = internalUrl.trim().replaceAll("/+$", "");
        // The homeserver's own callback for this provider: exact-match only, so a code can never be sent anywhere else.
        this.redirectUri = base.isEmpty() ? "" : base + "/_matrix/client/unstable/login/sso/callback/" + clientId;
    }

    private boolean live() {
        return enabled && tokens.configured() && !clientSecret.isBlank() && !redirectUri.isBlank();
    }

    @Operation(summary = "Authorize endpoint for the homeserver's single sign-on (browser). Needs the site session and the Matrix external-client right.")
    @ApiResponse(responseCode = "200", description = "An HTML page when sign-in cannot go on; a successful sign-in answers 302 to the app.",
            content = @Content(mediaType = "text/html", schema = @Schema(type = "string")))
    @GetMapping("/authorize")
    public Mono<ResponseEntity<String>> authorize(@RequestParam(name = "client_id", required = false) String cid,
                                                  @RequestParam(name = "redirect_uri", required = false) String ru,
                                                  @RequestParam(name = "response_type", required = false) String rt,
                                                  @RequestParam(name = "state", required = false) String state,
                                                  @RequestParam(name = "code_challenge", required = false) String challenge,
                                                  @RequestParam(name = "code_challenge_method", required = false) String method) {
        if (!live()) {
            return Mono.just(page(HttpStatus.SERVICE_UNAVAILABLE, "Not available",
                    "Signing in with your own Matrix app is not switched on here."));
        }
        // Never redirect anywhere we did not configure: a bad request is a page, not a redirect.
        if (!clientId.equals(cid) || !redirectUri.equals(ru) || !"code".equals(rt) || state == null || state.isBlank()
                || challenge == null || challenge.length() < 43 || !"S256".equals(method)) {
            return Mono.just(page(HttpStatus.BAD_REQUEST, "Request not understood",
                    "This sign-in request did not come from the homeserver. Start again from your Matrix app."));
        }
        return ReactiveSecurityContextHolder.getContext()
                .map(SecurityContext::getAuthentication)
                .filter(a -> a != null && a.isAuthenticated() && a.getPrincipal() instanceof Jwt)
                .map(a -> consentPage(a, state, challenge))
                .switchIfEmpty(Mono.fromSupplier(MatrixSsoController::signInPage));
    }

    @Operation(summary = "The Allow button: a signed-in person who was shown the Allow page confirms (or cancels) the request.")
    @PostMapping(value = "/authorize", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public Mono<ResponseEntity<String>> confirm(ServerWebExchange exchange) {
        if (!live()) {
            return Mono.just(page(HttpStatus.SERVICE_UNAVAILABLE, "Not available",
                    "Signing in with your own Matrix app is not switched on here."));
        }
        return exchange.getFormData().flatMap(this::confirmForm);
    }

    /** The Allow / Cancel form post: validate the request, honour a Cancel, otherwise grant for the signed-in person. */
    private Mono<ResponseEntity<String>> confirmForm(org.springframework.util.MultiValueMap<String, String> f) {
        String state = f.getFirst("state"), challenge = f.getFirst("code_challenge");
        if (state == null || state.isBlank() || challenge == null || challenge.length() < 43) {
            return Mono.just(page(HttpStatus.BAD_REQUEST, "Request not understood",
                    "Start again from your Matrix app."));
        }
        if ("deny".equals(f.getFirst("decision"))) {
            return Mono.just(denied(state));
        }
        return ReactiveSecurityContextHolder.getContext()
                .map(SecurityContext::getAuthentication)
                .filter(a -> a != null && a.isAuthenticated() && a.getPrincipal() instanceof Jwt)
                .flatMap(a -> tokens.consentValid(f.getFirst("consent"), ((Jwt) a.getPrincipal()).getSubject(), state, challenge)
                        ? grant(a, state, challenge)
                        : Mono.just(page(HttpStatus.BAD_REQUEST, "This page expired",
                                "Start the sign-in again from your Matrix app.")))
                .switchIfEmpty(Mono.fromSupplier(MatrixSsoController::signInPage));
    }

    /** Cancel: back to the Matrix app with {@code access_denied}. */
    private ResponseEntity<String> denied(String state) {
        String to = UriComponentsBuilder.fromUriString(redirectUri)
                .queryParam("error", "access_denied").queryParam("state", state).build().encode().toUriString();
        return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, to)
                .header(HttpHeaders.CACHE_CONTROL, "no-store").<String>build();
    }

    /** The page a signed-in person sees: who they are, what is asking, Allow / Cancel. Nothing is granted by seeing it. */
    private ResponseEntity<String> consentPage(Authentication a, String state, String challenge) {
        boolean allowed = a.getAuthorities().stream().anyMatch(g -> RIGHT.contains(g.getAuthority()));
        if (!allowed) {
            return page(HttpStatus.FORBIDDEN, "Not allowed to connect your own Matrix app",
                    "An administrator or moderator has to grant you that right first.");
        }
        Jwt jwt = (Jwt) a.getPrincipal();
        String who = firstNonBlank(jwt.getClaimAsString("preferred_username"), jwt.getClaimAsString("name"), jwt.getSubject());
        String consent = tokens.issueConsent(jwt.getSubject(), state, challenge);
        String nonce = newNonce();
        String body = "<h1>Allow your Matrix app to sign in?</h1>"
                + "<p>You are signed in as <strong>" + HtmlUtils.htmlEscape(who) + "</strong>.</p>"
                + "<p>A Matrix app (the one you just started signing in from) is asking to use your account on this "
                + "mesh. If that was you, choose <em>Allow</em>. If you did not start this, choose <em>Cancel</em>.</p>"
                + "<form method=\"post\" action=\"/oauth/matrix/authorize\">"
                + hidden("state", state) + hidden("code_challenge", challenge) + hidden("consent", consent)
                + "<button type=\"submit\" name=\"decision\" value=\"allow\" autofocus>Allow</button> "
                + "<button type=\"submit\" name=\"decision\" value=\"deny\" class=\"quiet\">Cancel</button></form>";
        return html(HttpStatus.OK, "Allow your Matrix app", body, nonce, "");
    }

    /** Not signed in: a small sign-in form on this page (the site's own /bff/login), then the Allow page. */
    private static ResponseEntity<String> signInPage() {
        String nonce = newNonce();
        String body = "<h1>Sign in to continue</h1><p>Sign in with your site account, then you will be asked to allow "
                + "your Matrix app.</p>"
                + "<form id=\"f\"><label>Username <input name=\"username\" autocomplete=\"username\" required></label>"
                + "<label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>"
                + "<button type=\"submit\">Sign in</button><p id=\"e\" role=\"alert\"></p></form>";
        String script = "document.getElementById('f').addEventListener('submit',function(ev){ev.preventDefault();"
                + "var f=ev.target,e=document.getElementById('e');e.textContent='';"
                + "fetch('/bff/login',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json'},"
                + "body:JSON.stringify({username:f.username.value,password:f.password.value})})"
                + ".then(function(r){if(r.ok){location.reload();}else{e.textContent='That sign-in did not work.';}})"
                + ".catch(function(){e.textContent='Could not reach the site. Try again.';});});";
        return html(HttpStatus.UNAUTHORIZED, "Sign in", body, nonce, script);
    }

    private static String hidden(String name, String value) {
        return "<input type=\"hidden\" name=\"" + name + "\" value=\"" + HtmlUtils.htmlEscape(value) + "\">";
    }

    private static String firstNonBlank(String... v) {
        for (String s : v) {
            if (s != null && !s.isBlank()) {
                return s;
            }
        }
        return "";
    }

    private static String newNonce() {
        byte[] b = new byte[16];
        new java.security.SecureRandom().nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** One page shape with its OWN nonce'd content-security-policy: the gateway's default is default-src 'none',
     *  which would blank any styled or scripted page. */
    private static ResponseEntity<String> html(HttpStatus s, String title, String body, String nonce, String script) {
        String page = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + HtmlUtils.htmlEscape(title) + "</title>"
                + "<style nonce=\"" + nonce + "\">body{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;"
                + "background:#14121c;color:#eee}label{display:block;margin:.6rem 0}input{display:block;width:100%;padding:.5rem;margin-top:.25rem}"
                + "button{padding:.6rem 1.2rem;border:0;border-radius:.4rem;background:#6d4cc4;color:#fff;font-size:1rem;cursor:pointer}"
                + "button.quiet{background:#444}#e{color:#ff9aa2}</style>"
                + "<body>" + body + (script.isEmpty() ? "" : "<script nonce=\"" + nonce + "\">" + script + "</script>") + "</body></html>";
        String csp = "default-src 'none'; style-src 'nonce-" + nonce + "'; script-src 'nonce-" + nonce + "'; "
                + "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
        return ResponseEntity.status(s).contentType(MediaType.TEXT_HTML).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header("Content-Security-Policy", csp).body(page);
    }

    private Mono<ResponseEntity<String>> grant(Authentication a, String state, String challenge) {
        boolean allowed = a.getAuthorities().stream().anyMatch(g -> RIGHT.contains(g.getAuthority()));
        if (!allowed) {
            return Mono.just(page(HttpStatus.FORBIDDEN, "Not allowed to connect your own Matrix app",
                    "An administrator or moderator has to grant you that right first."));
        }
        Jwt jwt = (Jwt) a.getPrincipal();
        return identity.matrixLocalpart(jwt)
                // The account must exist under the site's own password before the homeserver links to it; otherwise the
                // homeserver would create one the site could never sign in to. The mint registers it if absent.
                .flatMap(lp -> broker.mintMatrix(jwt.getSubject(), lp).thenReturn(lp))
                .map(lp -> {
                    String code = tokens.issueCode(lp, challenge, redirectUri);
                    String to = UriComponentsBuilder.fromUriString(redirectUri)
                            .queryParam("code", code).queryParam("state", state).build().encode().toUriString();
                    return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, to)
                            .header(HttpHeaders.CACHE_CONTROL, "no-store").<String>build();
                })
                .onErrorResume(e -> Mono.just(page(HttpStatus.BAD_GATEWAY, "Matrix is not answering",
                        "Try the sign-in from your app again in a minute.")));
    }

    @Operation(summary = "OpenID discovery document the homeserver reads: the browser-facing authorize URL on the public name, "
            + "and the token and userinfo URLs on the internal network.")
    @GetMapping("/openid-configuration")
    public ResponseEntity<Map<String, Object>> discovery() {
        if (!live()) {
            return json(HttpStatus.SERVICE_UNAVAILABLE, Map.of("error", "temporarily_unavailable"));
        }
        return json(HttpStatus.OK, Map.of(
                "issuer", publicUrl,
                "authorization_endpoint", publicUrl + "/oauth/matrix/authorize",
                "token_endpoint", internalUrl + "/bff/user/matrix-sso/token",
                "userinfo_endpoint", internalUrl + "/bff/user/matrix-sso/userinfo",
                "response_types_supported", java.util.List.of("code"),
                "grant_types_supported", java.util.List.of("authorization_code"),
                "code_challenge_methods_supported", java.util.List.of("S256"),
                "subject_types_supported", java.util.List.of("public"),
                "token_endpoint_auth_methods_supported", java.util.List.of("client_secret_post", "client_secret_basic"),
                "scopes_supported", java.util.List.of("openid", "profile")));
    }

    @Operation(summary = "Token endpoint for the homeserver (client secret + PKCE).")
    @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public Mono<ResponseEntity<Map<String, Object>>> token(ServerWebExchange exchange,
                                                           @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authz) {
        if (!live()) {
            return Mono.just(json(HttpStatus.SERVICE_UNAVAILABLE, Map.of("error", "temporarily_unavailable")));
        }
        return exchange.getFormData().map(form -> redeem(form, authz));
    }

    private ResponseEntity<Map<String, Object>> redeem(MultiValueMap<String, String> form, String authz) {
        String cid = form.getFirst("client_id");
        String secret = form.getFirst("client_secret");
        if (authz != null && authz.regionMatches(true, 0, "Basic ", 0, 6)) {
            try {
                String[] up = new String(Base64.getDecoder().decode(authz.substring(6).trim()), StandardCharsets.UTF_8)
                        .split(":", 2);
                cid = java.net.URLDecoder.decode(up[0], StandardCharsets.UTF_8);
                secret = up.length > 1 ? java.net.URLDecoder.decode(up[1], StandardCharsets.UTF_8) : "";
            } catch (IllegalArgumentException e) {
                return json(HttpStatus.UNAUTHORIZED, Map.of("error", "invalid_client"));
            }
        }
        if (!clientId.equals(cid) || secret == null || !MessageDigest.isEqual(
                secret.getBytes(StandardCharsets.UTF_8), clientSecret.getBytes(StandardCharsets.UTF_8))) {
            return json(HttpStatus.UNAUTHORIZED, Map.of("error", "invalid_client"));
        }
        if (!"authorization_code".equals(form.getFirst("grant_type"))) {
            return json(HttpStatus.BAD_REQUEST, Map.of("error", "unsupported_grant_type"));
        }
        var claims = tokens.redeemCode(form.getFirst("code"));
        if (claims.isEmpty() || !claims.get().redirectUri().equals(form.getFirst("redirect_uri"))
                || !MatrixSsoTokens.pkceMatches(form.getFirst("code_verifier"), claims.get().challenge())) {
            return json(HttpStatus.BAD_REQUEST, Map.of("error", "invalid_grant"));
        }
        return json(HttpStatus.OK, Map.of("access_token", tokens.issueAccessToken(claims.get().localpart()),
                "token_type", "Bearer", "expires_in", MatrixSsoTokens.ACCESS_TTL_SECONDS));
    }

    @Operation(summary = "Userinfo endpoint for the homeserver: the Matrix localpart the access token was issued for.")
    @GetMapping("/userinfo")
    public ResponseEntity<Map<String, Object>> userinfo(@RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authz) {
        if (!live()) {
            return json(HttpStatus.SERVICE_UNAVAILABLE, Map.of("error", "temporarily_unavailable"));
        }
        String t = authz != null && authz.regionMatches(true, 0, "Bearer ", 0, 7) ? authz.substring(7).trim() : null;
        return tokens.localpartOf(t)
                .<ResponseEntity<Map<String, Object>>>map(lp -> json(HttpStatus.OK,
                        Map.of("sub", lp, "preferred_username", lp, "name", lp)))
                .orElseGet(() -> json(HttpStatus.UNAUTHORIZED, Map.of("error", "invalid_token")));
    }

    private static ResponseEntity<Map<String, Object>> json(HttpStatus s, Map<String, Object> body) {
        return ResponseEntity.status(s).contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.CACHE_CONTROL, "no-store").body(body);
    }

    private static ResponseEntity<String> page(HttpStatus s, String title, String text) {
        String html = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>" + HtmlUtils.htmlEscape(title) + "</title>"
                + "<body style=\"font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem\">"
                + "<h1>" + HtmlUtils.htmlEscape(title) + "</h1><p>" + HtmlUtils.htmlEscape(text) + "</p>"
                + "<p><a href=\"/\">Back to the site</a></p></body></html>";
        return ResponseEntity.status(s).contentType(MediaType.TEXT_HTML).header(HttpHeaders.CACHE_CONTROL, "no-store").body(html);
    }
}

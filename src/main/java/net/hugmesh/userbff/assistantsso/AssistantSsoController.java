package net.hugmesh.userbff.assistantsso;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The sign-in provider for the assistant's chat web app (Open WebUI).
 *
 * <p>The app can delegate a login to an OpenID provider, but the platform has no browser-facing login page of its
 * own, so this is that page's stand-in, the same way the Matrix provider is. It issues a code only to a person who
 * is signed in on the site in this browser; the app trusts nothing else, so there is no second way in.
 *
 * <ul>
 *   <li>{@code GET authorize}: browser, on the SITE host (where the session cookie is). Validates the client and the
 *       exact redirect URI, then redirects back to the app with a code.</li>
 *   <li>{@code POST token}: app to us. Client secret + PKCE verifier + the code; returns an access token.</li>
 *   <li>{@code GET userinfo}: app to us. The access token; returns who the person is and whether they administer.</li>
 * </ul>
 * Ships dark: without {@code app.assistant-sso.enabled=true}, a client secret, a signing key and both URLs, every
 * endpoint answers 503.
 */
@Tag(name = "Assistant SSO provider", description = "Sign-in for the assistant's chat web app.")
@RestController
@RequestMapping("/bff/user/assistant-sso")
public class AssistantSsoController {

    /** The converter adds ROLE_USER to every signed-in member, so this is "any member". */
    static final Set<String> RIGHT = Set.of("ROLE_USER", "ROLE_MOD", "ROLE_ADMIN", "ROLE_SUPERADMIN");
    /** With {@code app.assistant-sso.require-role=true}: only holders of the assistant role (and administrators). */
    static final Set<String> RIGHT_WITH_ROLE = Set.of("ROLE_ASSISTANT", "ROLE_ADMIN", "ROLE_SUPERADMIN");
    private static final Set<String> ADMINS = Set.of("ROLE_ADMIN", "ROLE_SUPERADMIN");

    private final AssistantSsoTokens tokens;
    private final boolean requireRole;
    private final boolean enabled;
    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;
    private final String publicUrl;
    private final String internalUrl;

    public AssistantSsoController(AssistantSsoTokens tokens,
                                  @Value("${app.assistant-sso.enabled:false}") boolean enabled,
                                  @Value("${app.assistant-sso.require-role:false}") boolean requireRole,
                                  @Value("${app.assistant-sso.client-id:app-open-webui}") String clientId,
                                  @Value("${app.assistant-sso.client-secret:}") String clientSecret,
                                  @Value("${app.assistant-sso.redirect-uri:}") String redirectUri,
                                  @Value("${app.assistant-sso.public-url:}") String publicUrl,
                                  @Value("${app.assistant-sso.internal-url:http://hugmesh-user-bff-api:8080}") String internalUrl) {
        this.tokens = tokens;
        this.enabled = enabled;
        this.requireRole = requireRole;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        // The app's own callback: exact-match only, so a code can never be sent anywhere else.
        this.redirectUri = redirectUri == null ? "" : redirectUri.trim();
        this.publicUrl = publicUrl == null ? "" : publicUrl.trim().replaceAll("/+$", "");
        this.internalUrl = internalUrl.trim().replaceAll("/+$", "");
    }

    private boolean live() {
        return enabled && tokens.configured() && !clientSecret.isBlank() && !redirectUri.isBlank() && !publicUrl.isBlank();
    }

    @Operation(summary = "Authorize endpoint for the assistant app's single sign-on (browser). Needs the site session.")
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
                    "Signing in to the assistant is not switched on here."));
        }
        // Never redirect anywhere we did not configure: a bad request is a page, not a redirect.
        if (!clientId.equals(cid) || !redirectUri.equals(ru) || !"code".equals(rt) || state == null || state.isBlank()
                || challenge == null || challenge.length() < 43 || !"S256".equals(method)) {
            return Mono.just(page(HttpStatus.BAD_REQUEST, "Request not understood",
                    "This sign-in request did not come from the assistant. Start again from the assistant page."));
        }
        return ReactiveSecurityContextHolder.getContext()
                .map(SecurityContext::getAuthentication)
                .filter(a -> a != null && a.isAuthenticated() && a.getPrincipal() instanceof Jwt)
                .map(a -> grant(a, state, challenge))
                .switchIfEmpty(Mono.fromSupplier(() -> page(HttpStatus.UNAUTHORIZED, "Sign in to the site first",
                        "Open the site in this browser and sign in, then open the assistant again.")));
    }

    private ResponseEntity<String> grant(Authentication a, String state, String challenge) {
        Set<String> right = requireRole ? RIGHT_WITH_ROLE : RIGHT;
        if (a.getAuthorities().stream().noneMatch(g -> right.contains(g.getAuthority()))) {
            return page(HttpStatus.FORBIDDEN, "Not allowed", requireRole
                    ? "Your account does not have access to the assistant. Ask an administrator to give you the assistant role."
                    : "Your account cannot use the assistant.");
        }
        String code = tokens.issueCode(identityOf(a), challenge, redirectUri);
        String to = UriComponentsBuilder.fromUriString(redirectUri)
                .queryParam("code", code).queryParam("state", state).build().encode().toUriString();
        return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, to)
                .header(HttpHeaders.CACHE_CONTROL, "no-store").<String>build();
    }

    /** The person as the app should know them: stable subject, a name, an address, and admin or user. */
    static AssistantSsoTokens.Identity identityOf(Authentication a) {
        Jwt jwt = (Jwt) a.getPrincipal();
        String sub = jwt.getSubject();
        String username = firstNonBlank(jwt.getClaimAsString("preferred_username"), jwt.getClaimAsString("name"), sub);
        String email = firstNonBlank(jwt.getClaimAsString("email"), username.replaceAll("[^A-Za-z0-9._-]", "_") + "@members.invalid");
        String name = firstNonBlank(jwt.getClaimAsString("name"), username);
        boolean admin = a.getAuthorities().stream().anyMatch(g -> ADMINS.contains(g.getAuthority()));
        return new AssistantSsoTokens.Identity(sub, username, email, name, admin ? "admin" : "user");
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return "";
    }

    @Operation(summary = "OpenID discovery document the app reads: the browser-facing authorize URL on the site's public "
            + "name, and the token and userinfo URLs on the internal network.")
    @GetMapping("/openid-configuration")
    public ResponseEntity<Map<String, Object>> discovery() {
        if (!live()) {
            return json(HttpStatus.SERVICE_UNAVAILABLE, Map.of("error", "temporarily_unavailable"));
        }
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("issuer", publicUrl);
        doc.put("authorization_endpoint", publicUrl + "/oauth/assistant/authorize");
        doc.put("token_endpoint", internalUrl + "/bff/user/assistant-sso/token");
        doc.put("userinfo_endpoint", internalUrl + "/bff/user/assistant-sso/userinfo");
        doc.put("response_types_supported", List.of("code"));
        doc.put("grant_types_supported", List.of("authorization_code"));
        doc.put("code_challenge_methods_supported", List.of("S256"));
        doc.put("subject_types_supported", List.of("public"));
        doc.put("token_endpoint_auth_methods_supported", List.of("client_secret_post", "client_secret_basic"));
        doc.put("scopes_supported", List.of("openid", "profile", "email"));
        return json(HttpStatus.OK, doc);
    }

    @Operation(summary = "Token endpoint for the app (client secret + PKCE).")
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
                || !AssistantSsoTokens.pkceMatches(form.getFirst("code_verifier"), claims.get().challenge())) {
            return json(HttpStatus.BAD_REQUEST, Map.of("error", "invalid_grant"));
        }
        return json(HttpStatus.OK, Map.of("access_token", tokens.issueAccessToken(claims.get().identity()),
                "token_type", "Bearer", "expires_in", AssistantSsoTokens.ACCESS_TTL_SECONDS));
    }

    @Operation(summary = "Userinfo endpoint for the app: who the access token was issued for.")
    @GetMapping("/userinfo")
    public ResponseEntity<Map<String, Object>> userinfo(@RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authz) {
        if (!live()) {
            return json(HttpStatus.SERVICE_UNAVAILABLE, Map.of("error", "temporarily_unavailable"));
        }
        String t = authz != null && authz.regionMatches(true, 0, "Bearer ", 0, 7) ? authz.substring(7).trim() : null;
        return tokens.identityOf(t)
                .<ResponseEntity<Map<String, Object>>>map(who -> json(HttpStatus.OK, claims(who)))
                .orElseGet(() -> json(HttpStatus.UNAUTHORIZED, Map.of("error", "invalid_token")));
    }

    private static Map<String, Object> claims(AssistantSsoTokens.Identity who) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sub", who.subject());
        m.put("preferred_username", who.username());
        m.put("name", who.name());
        m.put("email", who.email());
        m.put("email_verified", true);
        m.put("roles", List.of(who.role()));
        return m;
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

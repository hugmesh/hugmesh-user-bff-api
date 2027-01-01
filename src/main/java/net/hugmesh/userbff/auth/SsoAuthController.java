package net.hugmesh.userbff.auth;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import net.hugmesh.authcore.config.SessionCookieService;
import net.hugmesh.authcore.config.SessionCookieWebFilter;
import net.hugmesh.authcore.web.dto.RegisterEmailRequest;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The login / registration / session surface owned by user-bff. The headline entrypoint is
 * NATIVE LOGIN: the browser posts {@code {username, password}} and this BFF verifies the
 * credential SERVER-SIDE against the INTERNAL Casdoor ({@link CasdoorLoginClient}) — Casdoor
 * is NEVER browser-exposed and the browser NEVER receives a JWT/access/refresh/id token, the
 * PKCE {@code code_verifier}, the {@code state}, or any Casdoor URL. Every account/session
 * write is DELEGATED to {@link AdminBffInternalClient} (admin-bff owns those tables; user-bff
 * has no such DB).
 *
 * <ul>
 *   <li>{@code POST /bff/login} — <b>native login</b>: server-side PKCE + state, verify creds
 *       at Casdoor {@code /api/login}; on {@code code} run the shared completion (exchange →
 *       provision → custody → {@code bff_} cookie); on MFA-required return a challenge (no
 *       cookie); on bad creds return {@code 401 invalid_credentials};</li>
 *   <li>{@code POST /bff/register} — email-provider registration; ensures the account +
 *       mints a session;</li>
 *   <li>{@code DELETE /bff/session} — the {@code /sessionOut} leg (revoke the session);</li>
 *   <li>{@code GET /bff/me} — the caller's account view (authenticated; NOT permitAll);</li>
 *   <li>{@code GET /bff/session} — the SAME view, permitAll + cookie-authenticated so the
 *       login SPA can hydrate straight after login (it then holds only the {@code bff_} cookie).</li>
 * </ul>
 *
 * <p>SHIPS DARK: with {@code app.bff.oidc.enabled=false} (the default) the
 * {@link CasdoorLoginClient}, the {@link OidcLoginCompletionService}'s exchange client, and
 * the {@link AdminBffInternalClient} are all fail-closed stubs, so {@code /login},
 * {@code /register} and {@code /session} resolve to {@code Mono.error} (503) — never a silent
 * success. Flip the flag (and provision the custody key + internal token) to go live.
 *
 * @see CasdoorLoginClient
 * @see OidcLoginCompletionService
 */
@Tag(name = "SSO auth", description =
        "Native login (server-side credential check) / register / session. Ships dark behind app.bff.oidc.enabled.")
@RestController
@RequestMapping("/bff")
public class SsoAuthController {

    /** Same header the session-authentication filter sets when it refuses a session. */
    private static final String DENIED_HEADER = "X-Bff-Denied";

    /**
     * The native-login request body. {@code username} + {@code password} are the credentials
     * verified server-side against Casdoor; {@code mfaPasscode} + {@code mfaType} complete a
     * second-factor challenge on the follow-up call (both optional).
     */
    public record NativeLoginRequest(String username, String password,
                                     String mfaPasscode, String mfaType) {}

    /** Success body — non-secret routing hints ONLY. NEVER a token/JWT. */
    public record LoginResult(boolean registrationComplete, String status, boolean mfaRequired) {}

    /** MFA-challenge body — a second factor is required; NO session was minted. */
    public record MfaChallenge(boolean mfaRequired, List<String> mfaType) {
        // Copy on the way IN and OUT so this response body cannot be mutated by (or
        // through) the caller after construction. Null is preserved; the accessor maps
        // it to an empty list.
        public MfaChallenge {
            mfaType = mfaType == null ? null : List.copyOf(mfaType);
        }

        @Override
        public List<String> mfaType() {
            return mfaType == null ? List.of() : List.copyOf(mfaType);
        }
    }

    /** Bad-credential body — a stable error code + Casdoor's (non-secret) message. */
    public record LoginError(String error, String message) {}

    private final CasdoorLoginClient casdoorLogin;
    private final OidcLoginCompletionService completion;
    private final AdminBffInternalClient adminBff;
    private final SessionCookieService cookies;
    private final String redirectUri;
    /** The per-domain ways to sign in (hugmesh-generator#1107); dark settings refuse nothing. */
    private final OAuthSettings signinSettings;

    public SsoAuthController(CasdoorLoginClient casdoorLogin,
                            OidcLoginCompletionService completion,
                            AdminBffInternalClient adminBff,
                            SessionCookieService cookies,
                            String redirectUri) {
        this(casdoorLogin, completion, adminBff, cookies, redirectUri,
                new OAuthSettings(false, null, null, ""));
    }

    @org.springframework.beans.factory.annotation.Autowired
    public SsoAuthController(CasdoorLoginClient casdoorLogin,
                            OidcLoginCompletionService completion,
                            AdminBffInternalClient adminBff,
                            SessionCookieService cookies,
                            @Value("${app.bff.oidc.redirect-uri:https://hugmesh.net/login/callback}")
                            String redirectUri,
                            OAuthSettings signinSettings) {
        this.casdoorLogin = casdoorLogin;
        this.completion = completion;
        this.adminBff = adminBff;
        this.cookies = cookies;
        this.redirectUri = redirectUri;
        this.signinSettings = signinSettings;
    }

    @Operation(summary = "Native login: verify username+password SERVER-SIDE at Casdoor, then "
            + "exchange the code, provision the account+session and set the bff_ cookie. "
            + "200 {registrationComplete,status,mfaRequired:false} on success; 200 {mfaRequired:true} "
            + "when a second factor is needed (no cookie); 401 invalid_credentials on bad creds. "
            + "503 when the SSO surface is dark.")
    @PostMapping("/login")
    public Mono<ResponseEntity<Object>> login(@RequestBody NativeLoginRequest req,
                                              ServerWebExchange exchange) {
        // A domain that does not offer a password (its Studio sign-in methods leave it out)
        // refuses one here, before Casdoor sees the credential (hugmesh-generator#1107).
        if (signinSettings.passwordRefused(OAuthController.host(exchange))) {
            return Mono.just(ResponseEntity.status(HttpStatus.FORBIDDEN).body((Object)
                    new LoginError("password_disabled",
                            "this domain does not offer sign-in with a password")));
        }
        // Generate the PKCE pair + state SERVER-SIDE — none of these ever reach the browser.
        Pkce pkce = Pkce.generate();
        String state = Pkce.randomState();
        return casdoorLogin.login(req.username(), req.password(), state, pkce.challenge(),
                        redirectUri, req.mfaPasscode(), req.mfaType())
                .flatMap(result -> loginOutcome(result, pkce, exchange));
    }

    /**
     * The one answer to every refused sign-in. Casdoor's own wording ("The user ... doesn't
     * exist", "you have 3 remaining chances") tells a stranger which accounts exist.
     */
    static final String LOGIN_REFUSED =
            "Sign-in failed. Check your username, password and code. After several failed tries, wait 15 minutes.";

    /** Map one Casdoor {@code /api/login} outcome to the {@link #login} response. */
    private Mono<ResponseEntity<Object>> loginOutcome(CasdoorLoginClient.CasdoorLoginResult result,
                                                      Pkce pkce, ServerWebExchange exchange) {
        return switch (result.kind()) {
            // Credentials verified → redeem the one-time code via the SHARED completion
            // (exchange → provision → custody → bff_ cookie). No token reaches the browser.
            case CODE -> completion.complete(result.code(), pkce.verifier(), redirectUri, exchange)
                    .map(c -> ResponseEntity.ok((Object)
                            new LoginResult(c.registrationComplete(), c.status(), false)));
            // Second factor required → challenge the caller. NO session, NO cookie.
            case MFA_REQUIRED -> Mono.just(ResponseEntity.ok((Object)
                    new MfaChallenge(true, result.mfaTypes())));
            // Bad password / disabled user / wrong passcode → 401, no session.
            case ERROR -> Mono.just(ResponseEntity.status(HttpStatus.UNAUTHORIZED).body((Object)
                    new LoginError("invalid_credentials", LOGIN_REFUSED)));
        };
    }

    @Operation(summary = "Email-provider registration: ensure the account. "
            + "503 when the SSO surface is dark.")
    @PostMapping("/register")
    public Mono<ResponseEntity<Map<String, Object>>> register(@RequestBody RegisterEmailRequest req,
                                                              ServerWebExchange exchange) {
        // Gate the account-provisioning entrypoint on the allowlist so an unlisted email cannot
        // self-provision an account + session via /register (this is a permitAll, mutating
        // surface). 403 BEFORE ensureAccount when not allowed; fail-closed.
        //
        // hugmesh-user-bff-api#13, defect 2. Two DIFFERENT keys are in play and must not be
        // conflated: the INVITE row is keyed by email under admin-bff's "google" allowlist
        // namespace (admin-bff's allowlist switch knows only google/discord; "email" answers
        // 400 "unknown provider"), while the ACCOUNT is keyed casdoor:<subject> (operator
        // decision: matches native login, whose subject is the id_token's email claim first).
        String email = req.email() == null ? "" : req.email().trim().toLowerCase(Locale.ROOT);
        if (email.isEmpty()) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "email is required"));
        }
        return adminBff.allowlistCheck(INVITE_NAMESPACE, email)
                .flatMap(allowed -> Boolean.TRUE.equals(allowed)
                        ? adminBff.ensureAccount("casdoor", casdoorHandle(email))
                        : Mono.error(new ResponseStatusException(HttpStatus.FORBIDDEN,
                                "not allowed to register")))
                // An already-complete account is NOT re-registerable: this endpoint is
                // unauthenticated at the BFF, so minting a session for an existing complete
                // account would hand its session to anyone who knows an invited email.
                .flatMap(account -> account.registrationComplete()
                        ? Mono.<AdminBffInternalClient.AccountView>error(new ResponseStatusException(
                                HttpStatus.CONFLICT,
                                "registration conflicts with an existing account; sign in instead"))
                        : Mono.just(account))
                .flatMap(account -> adminBff.createSession(account.id())
                        .map(session -> emitAndSession(exchange, account, session)));
    }

    /** admin-bff's allowlist namespace that holds email invites ({@code isEmailInvited}). */
    static final String INVITE_NAMESPACE = "google";

    /**
     * The {@code handle} for {@code ensureAccount("casdoor", ...)}. admin-bff decodes that
     * handle as an id_token when it has exactly three dot-separated parts, so a bare address
     * like {@code first.last@example.com} (two dots) would be misread as a JWT and rejected
     * 400. Those (and only those) are wrapped in an UNSIGNED envelope carrying just the
     * {@code email} claim, which admin-bff resolves to the same {@code casdoor:<email>} key
     * a real id_token with that email claim yields. Every other address goes bare.
     */
    static String casdoorHandle(String email) {
        if (email.split("\\.").length != 3) {
            return email;
        }
        java.util.Base64.Encoder b64 = java.util.Base64.getUrlEncoder().withoutPadding();
        java.nio.charset.Charset utf8 = java.nio.charset.StandardCharsets.UTF_8;
        String header = b64.encodeToString("{\"alg\":\"none\"}".getBytes(utf8));
        String claims = b64.encodeToString(("{\"email\":" + jsonString(email) + "}").getBytes(utf8));
        return header + "." + claims + ".x";
    }

    private static String jsonString(String v) {
        StringBuilder sb = new StringBuilder("\"");
        for (char c : v.toCharArray()) {
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c < 0x20) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.append('"').toString();
    }

    @Operation(summary = "Revoke the caller's session (sessionOut) and expire the bff_ cookie. "
            + "503 when the SSO surface is dark.")
    @DeleteMapping("/session")
    public Mono<ResponseEntity<Void>> sessionOut(ServerWebExchange exchange) {
        String token = bffTokenFrom(exchange);
        if (token == null) {
            return Mono.just(ResponseEntity.noContent().build());
        }
        return adminBff.deleteSession(token).thenReturn(expireCookie());
    }

    /**
     * {@code POST /bff/sessionOut} — the LEGACY path host-shell and login-ui actually call
     * (hugmesh-generator#549: the fe route tables now send it here instead of admin-bff's
     * broken same-named endpoint, which read the token from a header a browser never sends
     * and could not expire the cookie). A pure alias of {@link #sessionOut(ServerWebExchange)}
     * so there is exactly ONE implementation of "revoke this session" to keep correct —
     * decision 25 (legacy paths reach parity in user-bff) applied to sign-out.
     */
    @Operation(summary = "Alias of DELETE /bff/session for the POST /bff/sessionOut clients "
            + "actually call. Revoke the caller's session and expire the bff_ cookie. "
            + "503 when the SSO surface is dark.")
    @PostMapping("/sessionOut")
    public Mono<ResponseEntity<Void>> sessionOutLegacyAlias(ServerWebExchange exchange) {
        return sessionOut(exchange);
    }

    @Operation(summary = "The caller's account view (from admin-bff). Authenticated. "
            + "503 when the SSO surface is dark.")
    @GetMapping("/me")
    public Mono<Map<String, Object>> me(ServerWebExchange exchange) {
        return sessionView(exchange);
    }

    @Operation(summary = "The caller's session view (from admin-bff), read from the bff_ cookie. "
            + "PermitAll + cookie-authenticated (NO JWT) so the login SPA can hydrate its session "
            + "straight after login — when the browser holds only the bff_ cookie, not a "
            + "gateway-minted JWT (which is what /me requires). Same body as /me. 401 when there is no "
            + "session; 503 when the SSO surface is dark.")
    @GetMapping("/session")
    public Mono<Map<String, Object>> session(ServerWebExchange exchange) {
        return sessionView(exchange);
    }

    /**
     * The caller's account/session view, keyed on the opaque {@code bff_} session and resolved
     * via admin-bff. Shared by {@code GET /bff/me} (authenticated) and {@code GET /bff/session}
     * (permitAll, cookie-only — the login-ui hydrate path). 401 when no session; fail-closed 503
     * (stub error) while the SSO surface is dark — never a fabricated local view.
     *
     * <p>The session's status goes through the SAME allow-list as the session-authentication
     * filter ({@link SessionStatusPolicy}): only an explicit {@code active} session gets a view.
     * Suspended, banned, missing or unknown status is 403 with a constant
     * {@code X-Bff-Denied} reason. This check is needed here and not only in the filter: the
     * filter authenticates from the {@code Authorization} header first, so a request carrying
     * an active {@code bff_} bearer (or a valid JWT) plus a non-active {@code bff_session}
     * cookie used to reach this method with the filter never having looked at the cookie.
     */
    private Mono<Map<String, Object>> sessionView(ServerWebExchange exchange) {
        String token = sessionViewToken(exchange);
        if (token == null) {
            return Mono.error(new ResponseStatusException(HttpStatus.UNAUTHORIZED, "no session"));
        }
        // Resolve the account FROM the opaque session token (admin-bff introspect → account id →
        // full view). NOT getAccount(token): a bff_ session token is never an account id
        // (provider:handle), so getAccount(token) always 404'd — /bff/me + /bff/session both
        // failed (masked while the SSO surface shipped dark).
        return adminBff.resolveSession(token)
                .map(resolution -> activeView(exchange, resolution));
    }

    /** The view of an ACTIVE session; any other status is a 403 with a constant reason. */
    private static Map<String, Object> activeView(ServerWebExchange exchange,
                                                  AdminBffInternalClient.SessionResolution resolution) {
        SessionStatusPolicy.Verdict verdict = SessionStatusPolicy.classify(resolution.status());
        if (verdict != SessionStatusPolicy.Verdict.ACTIVE) {
            exchange.getResponse().getHeaders().set(DENIED_HEADER, "account-" + verdict.reason());
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "account-" + verdict.reason());
        }
        AdminBffInternalClient.AccountView account = resolution.account();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", account.id());
        out.put("provider", account.provider());
        out.put("handle", account.handle());
        // The name a person is shown as (the host shell's profile menu reads `label`). Without
        // it the shell falls back to the account id, and a Casdoor account's id and handle are
        // the subject UUID: "casdoor:<uuid>" where the name belongs. Omitted when unknown (an
        // older admin-bff), never derived from the handle, which for those accounts IS the UUID.
        if (!account.displayName().isBlank()) {
            out.put("label", account.displayName());
        }
        out.put("registrationComplete", account.registrationComplete());
        out.put("roles", account.roles());
        return out;
    }

    /**
     * admin-bff {@code emitAndSession} parity for {@code /register}: mint the opaque {@code bff_}
     * cookie (when {@code app.session.cookie.enabled}) AND keep the token in the body (vestigial)
     * so existing token-in-body clients keep working. NOTE: {@code /login} deliberately does NOT
     * use this — a native-login response NEVER carries the session token in the body (cookie only).
     */
    private ResponseEntity<Map<String, Object>> emitAndSession(
            ServerWebExchange exchange, AdminBffInternalClient.AccountView account,
            AdminBffInternalClient.SessionView session) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", session.token());
        body.put("id", account.id());
        body.put("provider", account.provider());
        body.put("registrationComplete", account.registrationComplete());
        body.put("roles", account.roles());
        ResponseEntity.BodyBuilder builder = ResponseEntity.ok();
        if (cookies.enabled()) {
            builder.header("Set-Cookie", cookies.mint(exchange.getRequest(), session.token()).toString());
        }
        return builder.body(body);
    }

    private ResponseEntity<Void> expireCookie() {
        if (cookies.enabled()) {
            ResponseCookie expired = cookies.expire();
            return ResponseEntity.noContent().header("Set-Cookie", expired.toString()).build();
        }
        return ResponseEntity.noContent().build();
    }

    /**
     * The session the view describes: a {@code bff_} bearer in the {@code Authorization} header
     * first, else the {@code bff_session} cookie — the same priority the session-authentication
     * filter uses, so when the filter authenticated a {@code bff_} bearer the view is of that
     * same session, not of a different cookie. A non-{@code bff_} bearer (a JWT) falls back to
     * the cookie, which the filter did not examine; {@link #sessionView} therefore applies the
     * status allow-list itself instead of relying on the filter.
     */
    private static String sessionViewToken(ServerWebExchange exchange) {
        String authHeader = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (authHeader != null) {
            String trimmed = authHeader.trim();
            if (trimmed.regionMatches(true, 0, "Bearer ", 0, 7)) {
                String candidate = trimmed.substring(7).trim();
                if (candidate.startsWith("bff_")) {
                    return candidate;
                }
            }
        }
        String cookie = bffTokenFrom(exchange);
        return cookie == null || cookie.isBlank() ? null : cookie;
    }

    /** The opaque {@code bff_} session token from the cookie. Null when absent — callers
     *  fail closed. Sign-out revokes the cookie's session because it is the cookie it expires. */
    private static String bffTokenFrom(ServerWebExchange exchange) {
        var cookie = exchange.getRequest().getCookies()
                .getFirst(SessionCookieWebFilter.SESSION_COOKIE);
        return cookie == null ? null : cookie.getValue();
    }
}

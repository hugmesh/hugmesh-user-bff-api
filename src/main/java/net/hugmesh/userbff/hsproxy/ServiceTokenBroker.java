package net.hugmesh.userbff.hsproxy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;
import net.hugmesh.userbff.auth.CanonicalIdentityResolver;
import net.hugmesh.userbff.federation.FederationHttpClientSsl;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * Mints (or recovers) REAL Matrix (tuwunel) and Mastodon (Akkoma) homeserver-NATIVE
 * access tokens server-side (reactive), so the user-ui never holds homeserver
 * credentials — the BFF mints them against the real services and holds them in the
 * custody store. The reactive port of the admin-bff {@code ServiceTokenBroker}
 * register-then-login (Matrix) / password-grant (Mastodon) brokering.
 *
 * <p>D6 difference from admin-bff: the mint goes through the per-pod mTLS proxy sidecars
 * ({@code tuwunel-proxy:4443} / {@code akkoma-proxy:4443}, {@code ssl_verify_client on})
 * over the existing {@link FederationHttpClientSsl} client-cert presentation — NOT the
 * direct homeserver service — so brokered traffic is gated by the gateway revocation
 * filter. On a successful mint the token is encrypted + UPSERTed into the
 * {@link HsTokenCustody custody store} AND its SHA-256 hash is written to the gateway via
 * {@link HsTokenRevocationHashWriter} (so the gateway's
 * {@code HomeserverTokenRevocationFilter} keeps working).
 *
 * <p>The mint result ({@link MintedToken}) is IN-PROCESS ONLY — never serialised to a
 * client. The proxy uses it to inject the homeserver-native bearer and nothing more.
 */
@Service
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Spring constructor injection: the container owns this singleton collaborator and it is never mutated after construction; a defensive copy of a bean is meaningless (not caller-owned mutable data).")
public class ServiceTokenBroker {

    private static final Logger log = LoggerFactory.getLogger(ServiceTokenBroker.class);

    /**
     * Jackson-2 mapper used to parse homeserver JSON responses OFF the WebFlux
     * codec path (see {@link #postJson}). Boot 4's reactive JSON codec is Jackson 3
     * (tools.jackson), which cannot decode into this Jackson-2 {@link JsonNode}
     * type — so the response is read as a String (always codec-safe) and parsed
     * here. Thread-safe for {@code readTree}.
     */
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** OAuth scopes for the broker's app + minted user tokens (Mastodon/Akkoma). */
    private static final String MASTODON_SCOPES = "read write follow";

    private final WebClient matrix;
    private final WebClient mastodon;
    private final String svcPassword;
    /** The homeserver's registration token; blank = the homeserver registers without one. */
    private final String matrixRegistrationToken;
    private final String mastodonEmailDomain;
    private final HsTokenCustody custody;
    private final HsTokenRevocationHashWriter hashWriter;

    /**
     * Owner subject -> the account's human-readable name (admin-bff's
     * {@code AccountView.displayName}), best-effort: completes {@code ""} when unknown. Used ONLY
     * by the post-mint display-name reconcile ({@link #reconcileMatrixDisplayName} /
     * {@link #reconcileMastodonDisplayName}); never consulted for identity.
     */
    private final Function<String, Mono<String>> displayNameLookup;

    /** Upper bound on the whole post-mint display-name reconcile. It runs AFTER the custody
     *  upsert, so a slow homeserver profile endpoint can only delay the mint's completion by this
     *  much, and a timeout is swallowed like any other reconcile failure. */
    static final Duration DISPLAY_NAME_RECONCILE_TIMEOUT = Duration.ofSeconds(5);

    /** Mastodon caps {@code display_name} at 30 characters (Akkoma's default limit is higher);
     *  the name is truncated to fit the stricter of the two so one value works on both. */
    static final int MASTODON_DISPLAY_NAME_MAX = 30;

    /** Lazily-registered doorkeeper app creds ({@code client_id}/{@code client_secret})
     *  — see {@link #ensureMastodonApp}. In-process cache only. */
    private final java.util.concurrent.atomic.AtomicReference<JsonNode> mastodonApp =
            new java.util.concurrent.atomic.AtomicReference<>();

    /**
     * Base URLs default to the per-pod mTLS proxy sidecars (the D6 resolved
     * architecture: the sidecars front the homeservers and pass the Authorization
     * bearer through unchanged). The {@link FederationHttpClientSsl} connector presents
     * this BFF's cluster-CA client identity so the sidecars' {@code ssl_verify_client on}
     * handshake succeeds. Env-overridable.
     */
    @Autowired
    public ServiceTokenBroker(
            FederationHttpClientSsl mtls,
            @Value("${app.hs-token.matrix-url:https://tuwunel-proxy.hugmesh-backend.svc.cluster.local:4443}") String matrixUrl,
            @Value("${app.hs-token.mastodon-url:https://akkoma-proxy.hugmesh-backend.svc.cluster.local:4443}") String mastodonUrl,
            @Value("${app.hs-token.svc-password}") String svcPassword,
            @Value("${app.hs-token.matrix-registration-token:}") String matrixRegistrationToken,
            @Value("${app.hs-token.mastodon-email-domain:}") String mastodonEmailDomain,
            HsTokenCustody custody,
            HsTokenRevocationHashWriter hashWriter,
            ObjectProvider<CanonicalIdentityResolver> identity) {
        HttpClient httpClient = mtls.customize(HttpClient.create());
        ReactorClientHttpConnector connector = new ReactorClientHttpConnector(httpClient);
        this.matrix = WebClient.builder().baseUrl(matrixUrl).clientConnector(connector).build();
        // Plain-HTTP homeserver base (the compose stack talks to mastodon-web:3000
        // directly, no TLS sidecar): assert the edge protocol so mainline Mastodon's
        // force_ssl doesn't 308 every API call (its /health is exempt, so the service
        // LOOKS fine while every real call bounces). The cluster's akkoma-proxy leg is
        // https, so the header is never added there — the sidecar owns proto metadata.
        WebClient.Builder mastodonBuilder = WebClient.builder()
                .baseUrl(mastodonUrl).clientConnector(connector);
        if (mastodonUrl != null && mastodonUrl.startsWith("http://")) {
            mastodonBuilder.defaultHeader("X-Forwarded-Proto", "https");
        }
        this.mastodon = mastodonBuilder.build();
        this.svcPassword = svcPassword;
        this.matrixRegistrationToken = matrixRegistrationToken;
        this.mastodonEmailDomain = mastodonEmailDomain;
        this.custody = custody;
        this.hashWriter = hashWriter;
        CanonicalIdentityResolver resolver = identity.getIfAvailable();
        this.displayNameLookup = resolver == null ? NO_DISPLAY_NAME : resolver::displayNameForSubject;
    }

    /** The lookup used when no resolver is wired: every name is unknown, so no reconcile runs. */
    private static final Function<String, Mono<String>> NO_DISPLAY_NAME = subject -> Mono.just("");

    /**
     * Test seam — inject pre-built {@link WebClient}s (e.g. backed by a stub
     * exchange) so the JSON decode path can be exercised without a live homeserver
     * or the mTLS connector. Production uses the {@code @Autowired} constructor above.
     */
    ServiceTokenBroker(WebClient matrix, WebClient mastodon, String svcPassword,
                       HsTokenCustody custody, HsTokenRevocationHashWriter hashWriter) {
        this(matrix, mastodon, svcPassword, "e2e.local", custody, hashWriter);
    }

    /** Test seam with an explicit mastodon email domain. */
    ServiceTokenBroker(WebClient matrix, WebClient mastodon, String svcPassword,
                       String mastodonEmailDomain,
                       HsTokenCustody custody, HsTokenRevocationHashWriter hashWriter) {
        this(matrix, mastodon, svcPassword, mastodonEmailDomain, custody, hashWriter, NO_DISPLAY_NAME);
    }

    /** Test seam with an explicit display-name lookup (owner subject -> name, "" = unknown). */
    ServiceTokenBroker(WebClient matrix, WebClient mastodon, String svcPassword,
                       String mastodonEmailDomain,
                       HsTokenCustody custody, HsTokenRevocationHashWriter hashWriter,
                       Function<String, Mono<String>> displayNameLookup) {
        this(matrix, mastodon, svcPassword, "", mastodonEmailDomain, custody, hashWriter, displayNameLookup);
    }

    /** Test seam with an explicit Matrix registration token. */
    ServiceTokenBroker(WebClient matrix, WebClient mastodon, String svcPassword,
                       String matrixRegistrationToken, String mastodonEmailDomain,
                       HsTokenCustody custody, HsTokenRevocationHashWriter hashWriter,
                       Function<String, Mono<String>> displayNameLookup) {
        this.matrixRegistrationToken = matrixRegistrationToken;
        this.displayNameLookup = displayNameLookup;
        this.matrix = matrix;
        this.mastodon = mastodon;
        this.mastodonEmailDomain = mastodonEmailDomain;
        this.svcPassword = svcPassword;
        this.custody = custody;
        this.hashWriter = hashWriter;
    }

    /** Sanitise a handle into a homeserver localpart (mirrors admin-bff matrixUser). */
    public static String localpart(String handle) {
        String base = (handle == null ? "user" : handle).split("@")[0].toLowerCase();
        String cleaned = base.replaceAll("[^a-z0-9._=/-]", "");
        return cleaned.isEmpty() ? "user" : cleaned;
    }

    /**
     * Fail-closed guard for an unprovisioned service password. The broker is an
     * unconditional {@code @Service} (the always-present proxy controllers inject it),
     * so {@code app.hs-token.svc-password} now carries an EMPTY default — a deploy that
     * leaves it unset boots cleanly instead of failing the whole context on an unresolved
     * placeholder. A mint without a password cannot succeed, so we 503 here BEFORE any
     * homeserver call — exactly how an unconfigured custody {@code key} (HsTokenCipher)
     * 503s rather than brokering with an empty/known credential. Returns {@code null}
     * when the password is present (caller proceeds normally).
     */
    private Mono<MintedToken> requireServicePassword() {
        if (svcPassword == null || svcPassword.isBlank()) {
            log.warn("[hs-token-broker] mint refused: app.hs-token.svc-password is unset (fail-closed 503)");
            return Mono.error(new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "homeserver token brokering unavailable: service password not configured"));
        }
        return null;
    }

    /**
     * Mint (or re-mint) a Matrix homeserver-native token for {@code ownerSubject} whose
     * homeserver handle is {@code localpart}: register, else password-login. On success
     * the token is encrypted + upserted into the owner's custody row AND its hash is
     * written to the gateway registry. Returns the in-process {@link MintedToken}.
     *
     * <p>SUSPENSION GUARD: user-bff has no local {@code SuspensionService} (that lives in
     * admin-bff, which owns a SEPARATE Postgres with mutual NetworkPolicy denial). The
     * source-of-truth suspension check is the gateway's {@code access_suspension} /
     * revocation filter — a suspended localpart's token is denied at the gateway on its
     * next request even though it minted here. This is a DOCUMENTED seam, not a silent
     * gap: re-introduce a local guard if user-bff ever gains a suspension mirror.
     */
    public Mono<MintedToken> mintMatrix(String ownerSubject, String localpart) {
        Mono<MintedToken> guard = requireServicePassword();
        if (guard != null) {
            return guard;
        }
        String user = localpart(localpart);
        // Register (or fall through to login if already registered), then persist the token.
        return matrixRegister(user, null)
                .flatMap(reg -> resolveMatrixToken(reg, user))
                .flatMap(node -> persist(ownerSubject, HsServiceTokenRow.PLATFORM_MATRIX,
                                new MintedToken(node.path("access_token").asText(), null, null, user))
                        .flatMap(token -> reconcileMatrixDisplayName(ownerSubject,
                                node.path("user_id").asText(""), user, token.accessToken())
                                .thenReturn(token)));
    }

    /**
     * The auth object that answers a homeserver's registration challenge. A server closed to
     * strangers offers {@code m.login.registration_token}: answer it with the configured token.
     * Without a token, or when the server offers no such stage, answer {@code m.login.dummy}
     * (the open-registration flow), which a closed server refuses.
     */
    static Map<String, Object> registrationAuth(JsonNode challenge, String token) {
        String session = challenge.path("session").asText("");
        if (token != null && !token.isBlank()) {
            for (JsonNode flow : challenge.path("flows")) {
                for (JsonNode stage : flow.path("stages")) {
                    if ("m.login.registration_token".equals(stage.asText())) {
                        return Map.of("type", "m.login.registration_token", "token", token, "session", session);
                    }
                }
            }
        }
        return Map.of("type", "m.login.dummy", "session", session);
    }

    /** Stage-2 register (the challenge's own stage) or password-login if the account already exists. */
    private Mono<JsonNode> resolveMatrixToken(JsonNode reg, String user) {
        if (reg.hasNonNull("access_token")) {
            // Register succeeded in one step — token is already in the response.
            return Mono.just(reg);
        }
        String session = reg.path("session").asText(null);
        Mono<JsonNode> stage2 = (session != null)
                ? matrixRegister(user, registrationAuth(reg, matrixRegistrationToken))
                : Mono.empty();
        // Already registered → password login.
        return stage2.filter(r -> r.hasNonNull("access_token"))
                .switchIfEmpty(matrixLogin(user).flatMap(login -> login.hasNonNull("access_token")
                        ? Mono.just(login)
                        : Mono.error(new IllegalStateException("matrix mint: no access_token"))));
    }

    /**
     * Mastodon/Akkoma localparts allow ONLY {@code [a-z0-9_]} (Mastodon rejects the
     * {@code .-=/} the Matrix charset permits with "must contain only letters, numbers
     * and underscores") and are capped at 30 CHARACTERS ("Username is too long
     * (maximum is 30 characters)" — live-verified; a folded 36-char casdoor-UUID handle
     * trips it). Disallowed characters FOLD to {@code '_'} (position-preserving, so
     * {@code a-b} and {@code a.b} stay distinct from {@code ab}); over-long names
     * TRUNCATE to 30 (a UUID keeps 28 significant hex chars ≈ 112 bits — collision-safe).
     */
    public static String mastodonLocalpart(String handle) {
        String base = (handle == null ? "user" : handle).split("@")[0].toLowerCase();
        String cleaned = base.replaceAll("[^a-z0-9_]", "_");
        if (cleaned.length() > 30) {
            cleaned = cleaned.substring(0, 30);
        }
        return cleaned.replaceAll("_", "").isEmpty() ? "user" : cleaned;
    }

    /**
     * Mint (or re-mint) a Mastodon/Akkoma homeserver-native token for
     * {@code ownerSubject} whose handle is {@code localpart} — the REAL OAuth contract
     * (live-verified against mainline Mastodon v4.3; Pleroma/Akkoma implements the same
     * three endpoints):
     *
     * <ol>
     *   <li><b>ensure an OAuth app</b> — {@code POST /api/v1/apps} (unauthenticated),
     *       cached in-process. Doorkeeper refuses BOTH grants below without
     *       {@code client_id}/{@code client_secret}, which is why the previous bare
     *       {@code {grant_type,username,password}} body never worked against any real
     *       server ({@code 401 invalid_client}) — it was ported from the mock-bff;</li>
     *   <li><b>recover</b> — password grant WITH the app creds, {@code username} = the
     *       account EMAIL ({@code <localpart>@<app.hs-token.mastodon-email-domain>};
     *       Mastodon authenticates by email, Pleroma accepts either); succeeds for an
     *       account this broker previously registered (password = svc-password);</li>
     *   <li><b>register</b> — on an empty/invalid grant, {@code client_credentials} →
     *       app token → {@code POST /api/v1/accounts} (username/email/svc-password/
     *       agreement), which returns a USER token directly. Needs the instance's
     *       registrations OPEN ({@code tootctl settings registrations open} on the
     *       compose stack). Mainline Mastodon additionally holds fresh accounts at
     *       403 until email-confirm ({@code tootctl accounts modify --confirm} —
     *       no SMTP on the local stack); Akkoma (the cluster target) requires no
     *       activation. A localpart someone ELSE owns (e.g. a tootctl-seeded account
     *       with a random password) fails BOTH legs → fail-closed, never a takeover.</li>
     * </ol>
     *
     * <p>Fail-closed gates: svc-password unset → 503 (shared guard);
     * {@code app.hs-token.mastodon-email-domain} unset → 503 (the email is load-bearing
     * for both legs, so there is no meaningful degraded mode). On success the token is
     * encrypted + upserted into the custody row AND its hash is written to the gateway
     * registry. Returns the in-process token.
     */
    public Mono<MintedToken> mintMastodon(String ownerSubject, String localpart) {
        Mono<MintedToken> guard = requireServicePassword();
        if (guard != null) {
            return guard;
        }
        if (mastodonEmailDomain == null || mastodonEmailDomain.isBlank()) {
            log.warn("[hs-token-broker] mastodon mint refused: app.hs-token.mastodon-email-domain is unset (fail-closed 503)");
            return Mono.error(new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "mastodon token brokering unavailable: email domain not configured"));
        }
        String user = mastodonLocalpart(localpart);
        String email = user + "@" + mastodonEmailDomain;
        return ensureMastodonApp()
                .flatMap(app -> mastodonPasswordGrant(app, email)
                        .switchIfEmpty(Mono.defer(() -> mastodonRegister(app, user, email))))
                .flatMap(node -> buildMastodonToken(node, ownerSubject, user));
    }

    /** What a Mastodon web sign-in produced: the cookies to hand the browser (raw {@code Set-Cookie}
     *  values, one per cookie name) and the same-origin path Mastodon wants the browser to continue to. */
    public record MastodonWebSignIn(java.util.List<String> setCookies, String redirectPath) {
        public MastodonWebSignIn {
            setCookies = java.util.List.copyOf(setCookies);
        }
    }

    private static final java.util.regex.Pattern CSRF_FIELD = java.util.regex.Pattern.compile(
            "name=\"authenticity_token\"\\s+value=\"([^\"]+)\"");

    /**
     * Sign the user in to Mastodon's WEB session (Devise) on their behalf, so a native client's browser-based OAuth
     * ({@code /oauth/authorize}) shows Mastodon's own consent screen without asking for a Mastodon password the user
     * never had: the account's password is the broker's service password (the same one {@link #mintMastodon} uses).
     *
     * <p>The caller has ALREADY proved who the user is and that they hold the external-client role; this method only
     * performs the sign-in for that one localpart. {@code browserCookies} are the Mastodon cookies the browser sent
     * ({@code name=value}), so Mastodon's {@code user_return_to} (the authorize URL it bounced to the sign-in page)
     * survives and the sign-in answers with a redirect back to it. Nothing but Mastodon's own cookies is ever passed.
     *
     * @return the cookies to set on the browser and the path to continue to; an error when the account is missing or
     *         Mastodon refused the sign-in (the caller maps it to a plain-language status)
     */
    public Mono<MastodonWebSignIn> mastodonWebSignIn(String localpart, java.util.List<String> browserCookies) {
        Mono<MintedToken> guard = requireServicePassword();
        if (guard != null) {
            return guard.then(Mono.<MastodonWebSignIn>empty());   // the shared guard's 503, carried through
        }
        if (mastodonEmailDomain == null || mastodonEmailDomain.isBlank()) {
            return Mono.error(new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "mastodon sign-in unavailable: email domain not configured"));
        }
        String email = mastodonLocalpart(localpart) + "@" + mastodonEmailDomain;
        java.util.Map<String, String> cookieValues = new LinkedHashMap<>();
        java.util.Map<String, String> setCookies = new LinkedHashMap<>();
        for (String c : browserCookies) {
            int eq = c.indexOf('=');
            if (eq > 0) {
                cookieValues.put(c.substring(0, eq).trim(), c.substring(eq + 1).trim());
            }
        }
        return mastodon.get().uri("/auth/sign_in")
                .headers(h -> h.set(org.springframework.http.HttpHeaders.COOKIE, cookieHeader(cookieValues)))
                .exchangeToMono(r -> r.bodyToMono(String.class).defaultIfEmpty("")
                        .map(body -> new Raw(r.statusCode().value(), r.headers().asHttpHeaders(), body)))
                .flatMap(page -> postMastodonSignIn(page, email, cookieValues, setCookies));
    }

    /** Submit the sign-in form read from {@code page}, carrying the cookie jar forward. */
    private Mono<MastodonWebSignIn> postMastodonSignIn(Raw page, String email,
                                                       java.util.Map<String, String> cookieValues,
                                                       java.util.Map<String, String> setCookies) {
        remember(page, cookieValues, setCookies);
        java.util.regex.Matcher m = CSRF_FIELD.matcher(page.body());
        if (page.status() != 200 || !m.find()) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                    "mastodon sign-in page unavailable"));
        }
        org.springframework.util.LinkedMultiValueMap<String, String> form =
                new org.springframework.util.LinkedMultiValueMap<>();
        form.add("authenticity_token", m.group(1));
        form.add("user[email]", email);
        form.add("user[password]", svcPassword);
        return mastodon.post().uri("/auth/sign_in")
                .headers(h -> h.set(org.springframework.http.HttpHeaders.COOKIE, cookieHeader(cookieValues)))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(org.springframework.web.reactive.function.BodyInserters.fromFormData(form))
                .exchangeToMono(r -> r.bodyToMono(String.class).defaultIfEmpty("")
                        .map(body -> new Raw(r.statusCode().value(), r.headers().asHttpHeaders(), body)))
                .map(done -> signedIn(done, cookieValues, setCookies));
    }

    /** Mastodon's answer to the sign-in form: a redirect means signed in; anything else is a refusal. */
    private MastodonWebSignIn signedIn(Raw done, java.util.Map<String, String> cookieValues,
                                       java.util.Map<String, String> setCookies) {
        remember(done, cookieValues, setCookies);
        if (done.status() / 100 != 3) {
            // Devise answers 200 (the form again) for a wrong password or an unknown email.
            throw new ResponseStatusException(HttpStatus.CONFLICT, "no Mastodon account to sign in to yet");
        }
        return new MastodonWebSignIn(
                java.util.List.copyOf(setCookies.values()),
                sameOriginPath(done.headers().getFirst(org.springframework.http.HttpHeaders.LOCATION)));
    }

    private record Raw(int status, org.springframework.http.HttpHeaders headers, String body) { }

    private static String cookieHeader(java.util.Map<String, String> values) {
        StringBuilder sb = new StringBuilder();
        values.forEach((k, v) -> sb.append(sb.length() == 0 ? "" : "; ").append(k).append('=').append(v));
        return sb.toString();
    }

    /** Fold a response's Set-Cookie headers into the running jar (what the next request sends) and the list handed
     *  to the browser (the last value per cookie name wins). */
    private static void remember(Raw r, java.util.Map<String, String> jar, java.util.Map<String, String> out) {
        java.util.List<String> raw = r.headers().get(org.springframework.http.HttpHeaders.SET_COOKIE);
        if (raw == null) {
            return;
        }
        for (String c : raw) {
            String pair = c.split(";", 2)[0];
            int eq = pair.indexOf('=');
            if (eq > 0) {
                jar.put(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
                out.put(pair.substring(0, eq).trim(), c);
            }
        }
    }

    /** Mastodon redirects to an absolute URL on ITS host; only the path and query are kept, so the browser stays on
     *  the public host. Anything that is not a plain absolute path becomes {@code /}. */
    static String sameOriginPath(String location) {
        if (location == null || location.isBlank()) {
            return "/";
        }
        try {
            java.net.URI u = java.net.URI.create(location.trim());
            String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
            if (!path.startsWith("/") || path.startsWith("//") || path.contains("\\")) {
                return "/";
            }
            return u.getRawQuery() == null ? path : path + "?" + u.getRawQuery();
        } catch (IllegalArgumentException e) {
            return "/";
        }
    }

    /**
     * The OAuth app this broker mints through, created lazily via the unauthenticated
     * {@code POST /api/v1/apps} and cached in-process (a lost race just creates one
     * extra doorkeeper app row — harmless). Never persisted; a restart re-registers.
     */
    private Mono<JsonNode> ensureMastodonApp() {
        JsonNode cached = mastodonApp.get();
        if (cached != null) {
            return Mono.just(cached);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("client_name", "hugmesh-user-bff-broker");
        body.put("redirect_uris", "urn:ietf:wg:oauth:2.0:oob");
        body.put("scopes", MASTODON_SCOPES);
        return postJson(mastodon, "/api/v1/apps", body)
                .flatMap(node -> {
                    if (!node.hasNonNull("client_id") || !node.hasNonNull("client_secret")) {
                        return Mono.error(new IllegalStateException(
                                "mastodon mint: app registration returned no client credentials"));
                    }
                    mastodonApp.compareAndSet(null, node);
                    return Mono.just(mastodonApp.get());
                });
    }

    /** Password-grant recover leg: yields the token node, or EMPTY when the grant is
     *  refused (unknown account / wrong password — the cue to try registration). */
    private Mono<JsonNode> mastodonPasswordGrant(JsonNode app, String email) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("grant_type", "password");
        body.put("username", email);
        body.put("password", svcPassword);
        body.put("client_id", app.path("client_id").asText());
        body.put("client_secret", app.path("client_secret").asText());
        body.put("scope", MASTODON_SCOPES);
        return postJson(mastodon, "/oauth/token", body)
                .filter(node -> node.hasNonNull("access_token"));
    }

    /** Register leg: client_credentials app token → {@code POST /api/v1/accounts},
     *  which returns a USER token directly on success. */
    private Mono<JsonNode> mastodonRegister(JsonNode app, String user, String email) {
        Map<String, Object> tokenBody = new LinkedHashMap<>();
        tokenBody.put("grant_type", "client_credentials");
        tokenBody.put("client_id", app.path("client_id").asText());
        tokenBody.put("client_secret", app.path("client_secret").asText());
        tokenBody.put("scope", MASTODON_SCOPES);
        return postJson(mastodon, "/oauth/token", tokenBody)
                .flatMap(tok -> mastodonCreateAccount(tok, user, email));
    }

    /** The {@link #mastodonRegister} leg after the app token: {@code POST /api/v1/accounts}. */
    private Mono<JsonNode> mastodonCreateAccount(JsonNode tok, String user, String email) {
        if (!tok.hasNonNull("access_token")) {
            return Mono.error(new IllegalStateException(
                    "mastodon mint: client_credentials grant returned no app token"));
        }
        Map<String, Object> reg = new LinkedHashMap<>();
        reg.put("username", user);
        reg.put("email", email);
        reg.put("password", svcPassword);
        reg.put("agreement", true);
        reg.put("locale", "en");
        return mastodon.post().uri("/api/v1/accounts")
                .contentType(MediaType.APPLICATION_JSON)
                .header("Authorization", "Bearer " + tok.path("access_token").asText())
                .bodyValue(reg)
                .exchangeToMono(resp -> resp.statusCode().is5xxServerError()
                        ? resp.createException().flatMap(e -> Mono.<String>error(e))
                        : resp.bodyToMono(String.class))
                .flatMap(ServiceTokenBroker::parseJson)
                .switchIfEmpty(Mono.fromSupplier(JsonNodeFactory.instance::objectNode));
    }

    /** Extract access/refresh/expiry from the Mastodon OAuth response and persist the token. */
    private Mono<MintedToken> buildMastodonToken(JsonNode node, String ownerSubject, String user) {
        if (!node.hasNonNull("access_token")) {
            return Mono.error(new IllegalStateException("mastodon mint: no access_token"));
        }
        String access = node.path("access_token").asText();
        String refresh = node.hasNonNull("refresh_token") ? node.path("refresh_token").asText() : null;
        Instant expiresAt = node.hasNonNull("expires_in")
                ? Instant.now().plus(node.path("expires_in").asLong(), ChronoUnit.SECONDS)
                : null;
        return persist(ownerSubject, HsServiceTokenRow.PLATFORM_MASTODON,
                        new MintedToken(access, refresh, expiresAt, user))
                .flatMap(token -> reconcileMastodonDisplayName(ownerSubject, user, access)
                        .thenReturn(token));
    }

    // ── Display-name reconcile (post-mint, best-effort) ─────────────────────────────
    //
    // A Casdoor account without an email is persisted by admin-bff with handle = localpart =
    // the Casdoor UUID, and neither homeserver registration call carries a display name. So
    // tuwunel shows "<uuid> 💕" (its default: localpart + new_user_displayname_suffix) and
    // Mastodon/Akkoma show an empty display_name, i.e. the truncated-UUID @handle, everywhere
    // a person's name should be. After every successful mint (register AND recover legs) the
    // broker writes the account's real name into the homeserver profile, but ONLY when that
    // profile still carries a default, so a name the person chose in a Matrix/fediverse
    // client is never overwritten. The localpart/@handle itself is NOT renamed: changing an
    // mxid or a fediverse nickname breaks every existing room membership and follow.
    //
    // Failure posture: the custody upsert has already succeeded when this runs, so every error
    // (admin-bff miss, homeserver 4xx/5xx — e.g. mainline Mastodon's 403 for an unconfirmed
    // account — or a timeout) is logged and swallowed. A reconcile can never fail a mint.

    /**
     * Set the Matrix displayname for {@code userId} (taken from the register/login response, never
     * rebuilt from the localpart) to the owner's name when the current one is a default.
     */
    Mono<Void> reconcileMatrixDisplayName(String ownerSubject, String userId, String localpart,
                                          String accessToken) {
        if (userId == null || userId.isBlank()) {
            return Mono.empty();
        }
        return Mono.defer(() -> displayNameLookup.apply(ownerSubject))
                .map(ServiceTokenBroker::cleanDisplayName)
                .filter(name -> isUsefulDisplayName(name, localpart))
                .flatMap(name -> matrixGetDisplayName(userId, accessToken)
                        .filter(current -> isDefaultMatrixDisplayName(current, localpart))
                        .flatMap(current -> matrixPutDisplayName(userId, accessToken, name)))
                .timeout(DISPLAY_NAME_RECONCILE_TIMEOUT)
                .onErrorResume(e -> {
                    log.warn("[hs-token-broker] matrix display-name reconcile skipped for {}: {}",
                            localpart, e.toString());
                    return Mono.empty();
                })
                .then();
    }

    /**
     * Set the Mastodon/Akkoma {@code display_name} of the token's own account to the owner's name
     * when the current one is a default (empty, or the bare username).
     */
    Mono<Void> reconcileMastodonDisplayName(String ownerSubject, String username, String accessToken) {
        return Mono.defer(() -> displayNameLookup.apply(ownerSubject))
                .map(ServiceTokenBroker::cleanDisplayName)
                .map(ServiceTokenBroker::truncateForMastodon)
                .filter(name -> isUsefulDisplayName(name, username))
                .flatMap(name -> mastodonVerifyCredentials(accessToken)
                        .filter(me -> isDefaultMastodonDisplayName(
                                me.path("display_name").asText(""),
                                me.path("username").asText(username)))
                        .flatMap(me -> mastodonUpdateDisplayName(accessToken, name)))
                .timeout(DISPLAY_NAME_RECONCILE_TIMEOUT)
                .onErrorResume(e -> {
                    log.warn("[hs-token-broker] mastodon display-name reconcile skipped for {}: {}",
                            username, e.toString());
                    return Mono.empty();
                })
                .then();
    }

    /**
     * Push a display name the person CHOSE (their user-bff profile {@code displayName}, the source
     * of truth for a chosen name) to the homeserver accounts they already have. Unlike the
     * post-mint reconcile this overwrites whatever the homeserver shows, because the person just
     * asked for this name; it skips the write when the profile already carries it (a Matrix
     * displayname change emits a member event into every joined room, so an unrelated profile
     * save must not re-announce an unchanged name).
     *
     * <p>Uses only tokens already in custody, NEVER mints: a person who has not used Matrix or
     * the fediverse yet has no account there, and their first mint's reconcile picks the name
     * up. Best-effort and bounded like the reconcile: every failure is logged and swallowed, so
     * a profile save can never fail on a homeserver leg.
     */
    public Mono<Void> pushChosenDisplayName(String ownerSubject, String name) {
        String clean = cleanDisplayName(name);
        if (clean.isEmpty() || ownerSubject == null || ownerSubject.isBlank()) {
            return Mono.empty();
        }
        Mono<Void> matrixLeg = Mono.defer(() -> custody.loadAccessToken(ownerSubject, HsServiceTokenRow.PLATFORM_MATRIX))
                .flatMap(token -> matrixWhoami(token)
                        .filter(userId -> !userId.isBlank())
                        .flatMap(userId -> matrixGetDisplayName(userId, token)
                                .filter(current -> !current.equals(clean))
                                .flatMap(current -> matrixPutDisplayName(userId, token, clean))))
                .timeout(DISPLAY_NAME_RECONCILE_TIMEOUT)
                .onErrorResume(e -> {
                    log.warn("[hs-token-broker] matrix display-name push skipped: {}", e.toString());
                    return Mono.empty();
                })
                .then();
        String mastodonName = truncateForMastodon(clean);
        Mono<Void> mastodonLeg = Mono.defer(() -> custody.loadAccessToken(ownerSubject, HsServiceTokenRow.PLATFORM_MASTODON))
                .flatMap(token -> mastodonVerifyCredentials(token)
                        .filter(me -> !me.path("display_name").asText("").equals(mastodonName))
                        .flatMap(me -> mastodonUpdateDisplayName(token, mastodonName)))
                .timeout(DISPLAY_NAME_RECONCILE_TIMEOUT)
                .onErrorResume(e -> {
                    log.warn("[hs-token-broker] mastodon display-name push skipped: {}", e.toString());
                    return Mono.empty();
                })
                .then();
        return Mono.when(matrixLeg, mastodonLeg);
    }

    /** {@code GET /account/whoami} -> the token's own {@code user_id} ("" when absent). */
    private Mono<String> matrixWhoami(String accessToken) {
        return matrix.get().uri("/_matrix/client/v3/account/whoami")
                .header("Authorization", "Bearer " + accessToken)
                .retrieve()
                .bodyToMono(String.class)
                .flatMap(ServiceTokenBroker::parseJson)
                .map(node -> node.path("user_id").asText(""));
    }

    /** Trim, and reject (blank) a name carrying control characters: it is about to become the
     *  label other people see, and admin-bff is trusted for the value, not for its bytes. */
    static String cleanDisplayName(String name) {
        if (name == null) {
            return "";
        }
        String trimmed = name.strip();
        return trimmed.codePoints().anyMatch(Character::isISOControl) ? "" : trimmed;
    }

    /** Cut to {@link #MASTODON_DISPLAY_NAME_MAX} code points (never splitting a surrogate pair). */
    static String truncateForMastodon(String name) {
        if (name.codePointCount(0, name.length()) <= MASTODON_DISPLAY_NAME_MAX) {
            return name;
        }
        return name.substring(0, name.offsetByCodePoints(0, MASTODON_DISPLAY_NAME_MAX)).strip();
    }

    /** A name worth writing: known, and different from the handle the profile already shows. */
    static boolean isUsefulDisplayName(String name, String localpart) {
        return name != null && !name.isBlank() && !name.equalsIgnoreCase(localpart);
    }

    /**
     * Whether {@code current} is a homeserver-generated default rather than a chosen name:
     * empty/absent, the bare localpart (Synapse; tuwunel with an empty suffix), or the localpart
     * followed by a space and a suffix with no letters or digits (tuwunel's default {@code "💕"},
     * Conduit's lightning bolt, or any other configured emoji suffix).
     */
    static boolean isDefaultMatrixDisplayName(String current, String localpart) {
        if (current == null || current.isBlank() || current.equals(localpart)) {
            return true;
        }
        String prefix = localpart + " ";
        return current.startsWith(prefix)
                && current.substring(prefix.length()).codePoints().noneMatch(Character::isLetterOrDigit);
    }

    /** Whether a Mastodon/Akkoma {@code display_name} is a default: empty, or the username itself
     *  (what Akkoma fills in when registration carries no name). */
    static boolean isDefaultMastodonDisplayName(String current, String username) {
        return current == null || current.isBlank() || current.equalsIgnoreCase(username);
    }

    /** {@code GET /profile/{userId}/displayname}; a 404 (no displayname set) reads as {@code ""}.
     *  {@code userId} is a URI-template variable, so {@code @} and {@code :} go out
     *  percent-encoded exactly as Matrix clients send them. */
    private Mono<String> matrixGetDisplayName(String userId, String accessToken) {
        return matrix.get().uri("/_matrix/client/v3/profile/{userId}/displayname", userId)
                .header("Authorization", "Bearer " + accessToken)
                .exchangeToMono(resp -> {
                    if (resp.statusCode().value() == 404) {
                        return resp.releaseBody().thenReturn("{}");
                    }
                    return resp.statusCode().is2xxSuccessful()
                            ? resp.bodyToMono(String.class).defaultIfEmpty("{}")
                            : resp.createException().flatMap(e -> Mono.<String>error(e));
                })
                .flatMap(ServiceTokenBroker::parseJson)
                .map(node -> node.path("displayname").asText(""))
                .defaultIfEmpty("");
    }

    private Mono<Boolean> matrixPutDisplayName(String userId, String accessToken, String name) {
        return matrix.put().uri("/_matrix/client/v3/profile/{userId}/displayname", userId)
                .header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("displayname", name))
                .retrieve()
                .toBodilessEntity()
                .thenReturn(Boolean.TRUE);
    }

    private Mono<JsonNode> mastodonVerifyCredentials(String accessToken) {
        return mastodon.get().uri("/api/v1/accounts/verify_credentials")
                .header("Authorization", "Bearer " + accessToken)
                .retrieve()
                .bodyToMono(String.class)
                .flatMap(ServiceTokenBroker::parseJson);
    }

    private Mono<Boolean> mastodonUpdateDisplayName(String accessToken, String name) {
        return mastodon.patch().uri("/api/v1/accounts/update_credentials")
                .header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("display_name", name))
                .retrieve()
                .toBodilessEntity()
                .thenReturn(Boolean.TRUE);
    }

    /** Encrypt + upsert the custody row AND write the gateway revocation hash, then
     *  return the in-process token. The hash write is best-effort (never blocks the
     *  mint); the custody upsert is authoritative (it must succeed). */
    private Mono<MintedToken> persist(String ownerSubject, String platform, MintedToken token) {
        return custody.upsert(ownerSubject, platform, token.accessToken(), token.refreshToken(),
                        token.expiresAt(), token.localpart())
                .then(hashWriter.recordBrokered(token.accessToken(), token.localpart(), platform))
                .thenReturn(token)
                .doOnSuccess(t -> log.debug("[broker] minted {} token for owner={} localpart={}",
                        platform, ownerSubject, token.localpart()));
    }

    // ── Matrix helpers ────────────────────────────────────────────────
    private Mono<JsonNode> matrixRegister(String username, Map<String, Object> auth) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("username", username);
        body.put("password", svcPassword);
        if (auth != null) {
            body.put("auth", auth);
        }
        return postJson(matrix, "/_matrix/client/v3/register", body);
    }

    private Mono<JsonNode> matrixLogin(String username) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", "m.login.password");
        body.put("identifier", Map.of("type", "m.id.user", "user", username));
        body.put("password", svcPassword);
        return postJson(matrix, "/_matrix/client/v3/login", body);
    }

    private Mono<JsonNode> postJson(WebClient client, String path, Object body) {
        return client.post().uri(path)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body)
                // The homeserver speaks PROTOCOL through 4xx bodies: Synapse's UIA
                // register flow returns the stage-2 `session` in a 401 (which
                // resolveMatrixToken consumes), a taken localpart is a 400
                // M_USER_IN_USE the register→login fallback must fall through on,
                // and a registration-disabled 403 likewise falls through to the
                // password login. retrieve() throws on ANY 4xx and killed the mint
                // at stage 1 — the UIA leg could never complete. Parse 2xx/4xx
                // bodies; only 5xx (homeserver-side failure, no protocol meaning)
                // stays an error. Downstream stays fail-closed either way: a 4xx
                // body without access_token/session ends in the explicit
                // "no access_token" error, never a minted row.
                // Boot 4's reactive JSON codec is Jackson 3 (tools.jackson) and
                // cannot decode into this Jackson-2 JsonNode; read the body as a
                // String (always codec-safe) and parse it with the Jackson-2 mapper.
                .exchangeToMono(resp -> resp.statusCode().is5xxServerError()
                        ? resp.createException().flatMap(e -> Mono.<String>error(e))
                        : resp.bodyToMono(String.class))
                .flatMap(ServiceTokenBroker::parseJson)
                .switchIfEmpty(Mono.fromSupplier(JsonNodeFactory.instance::objectNode));
    }

    /**
     * Parse a homeserver JSON body with the Jackson-2 {@link #MAPPER}. A blank or
     * empty body yields an empty {@link Mono} so the caller's {@code switchIfEmpty}
     * supplies an empty object node (preserving the prior empty-response behaviour).
     */
    private static Mono<JsonNode> parseJson(String json) {
        if (json == null || json.isBlank()) {
            return Mono.empty();
        }
        try {
            return Mono.just(MAPPER.readTree(json));
        } catch (JsonProcessingException e) {
            return Mono.error(new IllegalStateException(
                    "broker: invalid JSON response from homeserver", e));
        }
    }
}

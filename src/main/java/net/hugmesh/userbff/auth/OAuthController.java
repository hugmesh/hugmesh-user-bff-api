package net.hugmesh.userbff.auth;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import net.hugmesh.authcore.reserved.ReservedNames;
import net.hugmesh.userbff.profile.CasdoorUserClient;
import net.hugmesh.userbff.profile.UsernameSkeleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

/**
 * Sign in, and invite-gated sign-up, with Google or Discord (hugmesh-generator#1107).
 * SHIPS DARK ({@code app.bff.oauth.enabled=false}).
 *
 * <ul>
 *   <li>{@code GET /bff/oauth/providers} — the providers THIS host's domain offers (the
 *       login page draws a button for each). Empty while dark.</li>
 *   <li>{@code GET /bff/oauth/{provider}/start} — seals a state cookie and redirects to the
 *       provider.</li>
 *   <li>{@code GET /bff/oauth/{provider}/callback} — the provider's redirect back.</li>
 * </ul>
 *
 * <p><b>Sign-in</b> (the SIGNIN phase): the provider code goes to Casdoor, which exchanges it
 * itself, finds the account LINKED to the provider's id, runs MFA, and returns a one-time code
 * that the SAME completion as {@code POST /bff/login} redeems (exchange, provision, custody,
 * {@code bff_} cookie). No token, code, state or Casdoor URL reaches the browser.
 *
 * <p><b>Sign-up</b> (the SIGNUP phase): Casdoor sign-up stays OFF on every application, so an
 * unlinked person is refused by Casdoor ("does not exist and is not allowed to sign up"). The
 * callback then sends the browser back to the provider once more; on that return user-bff
 * exchanges the code ITSELF to learn the provider's immutable id and a VERIFIED email, checks
 * the invite in admin-bff's allowlist (Google: the verified email; Discord: the username, the
 * key invites are written under), creates the Casdoor account linked to that id, and sends the
 * browser to the provider a last time, now to sign in. Those extra redirects happen once per
 * person (operator decision, token path (a)).
 *
 * <p>Every refusal is a redirect to {@code /login?oauth=<reason>}, never a page that names an
 * internal detail: {@code unavailable}, {@code expired}, {@code denied}, {@code mfa},
 * {@code not_invited}, {@code unverified}, {@code taken}, {@code failed}.
 */
@Tag(name = "OAuth sign-in", description =
        "Google/Discord sign-in and invite-gated sign-up through Casdoor. Ships dark behind app.bff.oauth.enabled.")
@RestController
@RequestMapping("/bff/oauth")
public class OAuthController {

    private static final Logger log = LoggerFactory.getLogger(OAuthController.class);

    /** Where a refusal lands: the login page, with a reason it can explain. */
    static final String LOGIN = "/login";
    /** Where a completed sign-in lands. */
    static final String HOME = "/";
    /** Where a member lands after adding a provider to their own account: the user console's Sign-in methods page. */
    static final String LINK_RETURN = "/user/sign-in-methods";

    private final OAuthSettings settings;
    private final OAuthStateCodec codec;
    private final OAuthIdentityClient identity;
    private final CasdoorLoginClient casdoorLogin;
    private final OidcLoginCompletionService completion;
    private final AdminBffInternalClient adminBff;
    private final CasdoorUserClient casdoorUsers;
    private final String application;
    private final String redirectUri;
    private final boolean secureCookie;
    private final String linkReturn;

    @org.springframework.beans.factory.annotation.Autowired
    public OAuthController(OAuthSettings settings, OAuthStateCodec codec,
                           OAuthIdentityClient identity, CasdoorLoginClient casdoorLogin,
                           OidcLoginCompletionService completion, AdminBffInternalClient adminBff,
                           CasdoorUserClient casdoorUsers,
                           @Value("${app.bff.oidc.application:app-user-bff}") String application,
                           @Value("${app.bff.oidc.redirect-uri:https://hugmesh.net/login/callback}")
                           String redirectUri,
                           @Value("${app.session.cookie.secure:true}") boolean secureCookie,
                           @Value("${app.bff.oauth.link-return:" + LINK_RETURN + "}") String linkReturn) {
        this.settings = settings;
        this.codec = codec;
        this.identity = identity;
        this.casdoorLogin = casdoorLogin;
        this.completion = completion;
        this.adminBff = adminBff;
        this.casdoorUsers = casdoorUsers;
        this.application = application;
        this.redirectUri = redirectUri;
        this.secureCookie = secureCookie;
        this.linkReturn = linkReturn;
    }

    /** Without a link-return address: a linked account lands on the Sign-in methods page. */
    OAuthController(OAuthSettings settings, OAuthStateCodec codec, OAuthIdentityClient identity,
                    CasdoorLoginClient casdoorLogin, OidcLoginCompletionService completion,
                    AdminBffInternalClient adminBff, CasdoorUserClient casdoorUsers, String application,
                    String redirectUri, boolean secureCookie) {
        this(settings, codec, identity, casdoorLogin, completion, adminBff, casdoorUsers, application,
                redirectUri, secureCookie, LINK_RETURN);
    }

    @Operation(summary = "The sign-in providers this host's domain offers (empty while dark).")
    @GetMapping("/providers")
    public Map<String, Object> providers(ServerWebExchange exchange) {
        List<String> ids = settings.providersFor(host(exchange)).stream()
                .map(OAuthProvider::id).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("providers", codec.available() ? ids : List.of());
        return out;
    }

    @Operation(summary = "Start a Google/Discord sign-in: seal the state cookie, redirect to the provider.")
    @GetMapping("/{provider}/start")
    public Mono<ResponseEntity<Void>> start(@PathVariable("provider") String provider,
                                            ServerWebExchange exchange) {
        Optional<OAuthProvider> p = OAuthProvider.byId(provider);
        String host = host(exchange);
        if (p.isEmpty() || !settings.allows(host, p.get()) || !codec.available()) {
            return Mono.just(fail("unavailable", false));
        }
        return Mono.just(toProvider(p.get(), OAuthStateCodec.Phase.SIGNIN, host));
    }

    @Operation(summary = "The provider's redirect back: sign in through Casdoor, or run the invite leg.")
    @GetMapping("/{provider}/callback")
    public Mono<ResponseEntity<Void>> callback(@PathVariable("provider") String provider,
                                               @RequestParam(value = "code", required = false) String code,
                                               @RequestParam(value = "state", required = false) String state,
                                               @RequestParam(value = "error", required = false) String error,
                                               ServerWebExchange exchange) {
        String host = host(exchange);
        HttpCookie cookie = exchange.getRequest().getCookies().getFirst(OAuthStateCodec.COOKIE);
        Optional<OAuthStateCodec.State> sealed = codec.open(cookie == null ? null : cookie.getValue());
        Optional<OAuthProvider> p = OAuthProvider.byId(provider);
        // the binding: the provider's state must be the one sealed for THIS provider and host
        if (p.isEmpty() || sealed.isEmpty() || sealed.get().provider() != p.get()
                || !sealed.get().host().equals(host) || state == null
                || !state.equals(sealed.get().state())) {
            return Mono.just(fail("expired", true));
        }
        if (error != null && !error.isBlank()) {
            return Mono.just(fail("denied", true));
        }
        if (code == null || code.isBlank()) {
            return Mono.just(fail("failed", true));
        }
        if (!settings.allows(host, p.get())) {
            return Mono.just(fail("unavailable", true));
        }
        OAuthStateCodec.State s = sealed.get();
        Mono<ResponseEntity<Void>> leg = switch (s.phase()) {
            case SIGNIN -> signIn(p.get(), code, s, host, exchange);
            case LINK -> link(p.get(), code, s, host);
            case SIGNUP -> signUp(p.get(), code, host);
        };
        return leg.onErrorResume(e -> {
            log.warn("[oauth] {} {} leg failed: {}", p.get().id(), s.phase(), e.toString());
            // A member who was adding a provider is signed in: back to their page, not the sign-in form.
            return Mono.just(s.phase() == OAuthStateCodec.Phase.LINK ? linkResult("failed") : fail("failed", true));
        });
    }

    /** SIGNIN: Casdoor exchanges the code and signs in the linked account (or refuses). */
    private Mono<ResponseEntity<Void>> signIn(OAuthProvider p, String code,
                                              OAuthStateCodec.State s, String host,
                                              ServerWebExchange exchange) {
        Pkce pkce = Pkce.generate();
        return casdoorLogin.loginWithProvider(p.casdoorProvider(), code, s.state(),
                        pkce.challenge(), redirectUri, callbackUrl(host, p))
                .flatMap(result -> afterProviderLogin(result, pkce, p, host, exchange));
    }

    /** Casdoor refused the provider login: an unknown account goes on to the invite leg, anything else is logged
     *  (Casdoor's own message, trimmed; never the code) and answered with a plain failure. */
    private Mono<ResponseEntity<Void>> providerLoginRefused(CasdoorLoginClient.CasdoorLoginResult result,
                                                            OAuthProvider p, String host) {
        if (result.unknownAccount()) {
            return Mono.just(toProvider(p, OAuthStateCodec.Phase.SIGNUP, host));
        }
        String why = result.message() == null ? "" : result.message().replaceAll("[\\r\\n]+", " ");
        log.warn("[oauth] {} SIGNIN refused by Casdoor: {}", p.id(), why.length() > 200 ? why.substring(0, 200) : why);
        return Mono.just(fail("failed", true));
    }

    /** What a Casdoor provider-login answer means for the browser. */
    private Mono<ResponseEntity<Void>> afterProviderLogin(CasdoorLoginClient.CasdoorLoginResult result,
                                                          Pkce pkce, OAuthProvider p, String host,
                                                          ServerWebExchange exchange) {
        return switch (result.kind()) {
            case CODE -> completion.complete(result.code(), pkce.verifier(), redirectUri, exchange)
                    .map(done -> redirect(HOME, true));
            // The provider code is spent and Casdoor's MFA follow-up is bound to its
            // own session, which this server-side call does not hold: send the person
            // to the password form, which runs MFA, instead of a half-signed-in state.
            case MFA_REQUIRED -> Mono.just(fail("mfa", true));
            case ERROR -> providerLoginRefused(result, p, host);
        };
    }

    /**
     * LINK: a signed-in person adds this provider to their OWN account. The account name came out of the sealed state
     * (written when they were signed in, at {@code /bff/user/linked-accounts/{provider}/start}), never from the
     * request. The provider identity must be unused by every other account; an account that already holds a
     * DIFFERENT identity for this provider is refused (unlink first). Ends at the page they came from with
     * {@code ?link=ok|taken|exists|failed}.
     */
    private Mono<ResponseEntity<Void>> link(OAuthProvider p, String code, OAuthStateCodec.State s, String host) {
        Optional<OAuthSettings.Client> client = settings.client(p);
        if (client.isEmpty() || s.account() == null || s.account().isBlank()) {
            return Mono.just(linkResult("failed"));
        }
        String field = p.casdoorUserField();
        return identity.identify(p, client.get(), code, callbackUrl(host, p))
                .flatMap(who -> linkIdentity(field, who.id(), s.account()));
    }

    /** The link leg once the provider says who this is: refuse a taken or already-linked slot, else write it. */
    private Mono<ResponseEntity<Void>> linkIdentity(String field, String providerId, String account) {
        if (providerId == null || providerId.isBlank()) {
            return Mono.just(linkResult("failed"));
        }
        return casdoorUsers.usernameLinkedTo(field, providerId)
                .flatMap(owner -> owner.isPresent()
                        ? Mono.just(linkResult(owner.get().equals(account) ? "ok" : "taken"))
                        : linkFreeIdentity(field, providerId, account));
    }

    private Mono<ResponseEntity<Void>> linkFreeIdentity(String field, String providerId, String account) {
        return casdoorUsers.linkOf(account, field).flatMap(have -> {
            if (have.isEmpty()) {
                return Mono.just(linkResult("failed"));
            }
            if (!have.get().isBlank()) {
                return Mono.just(linkResult("exists"));
            }
            return casdoorUsers.linkExistingUser(account, field, providerId).thenReturn(linkResult("ok"));
        });
    }

    private ResponseEntity<Void> linkResult(String result) {
        return redirect(linkReturn + (linkReturn.contains("?") ? "&" : "?") + "link=" + result, true);
    }

    /** SIGNUP: learn who this is, check the invite, create the linked account, then sign in. */
    private Mono<ResponseEntity<Void>> signUp(OAuthProvider p, String code, String host) {
        Optional<OAuthSettings.Client> client = settings.client(p);
        if (client.isEmpty()) {
            return Mono.just(fail("unavailable", true));
        }
        return identity.identify(p, client.get(), code, callbackUrl(host, p))
                .flatMap(who -> signUpAs(p, who, host));
    }

    /** SIGNUP once the provider said who this is: refuse an unusable identity, else check the invite. */
    private Mono<ResponseEntity<Void>> signUpAs(OAuthProvider p, OAuthIdentityClient.Identity who, String host) {
        if (who.id() == null || who.id().isBlank()) {
            return Mono.just(fail("failed", true));
        }
        if (!who.hasVerifiedEmail() && p == OAuthProvider.GOOGLE) {
            return Mono.just(fail("unverified", true));
        }
        return findInvite(p, who)
                .flatMap(found -> found.invite().invited()
                        ? account(p, who, found, host)
                        : Mono.just(fail("not_invited", true)));
    }

    /**
     * Create, link or accept the account {@code username} for {@code who}: true when the
     * person may sign in to it, false when it already belongs to someone else.
     */
    private Mono<Boolean> claimAccount(Optional<String> link, String username, String field,
                                       OAuthIdentityClient.Identity who, boolean named) {
        if (link.isEmpty()) {
            return casdoorUsers.addLinkedUser(username, who.username(), who.email(),
                    field, who.id()).thenReturn(true);
        }
        String have = link.get();
        if (have.equals(who.id())) {
            return Mono.just(true);
        }
        if (named && have.isBlank()) {
            return casdoorUsers.linkExistingUser(username, field, who.id())
                    .thenReturn(true);
        }
        return Mono.just(false);
    }

    /**
     * An invite and how strongly it is tied to the person who holds it. A STRONG invite is
     * keyed by something that cannot be handed to someone else: Google's verified email, or
     * Discord's immutable user id. A WEAK one is keyed by a Discord username, which a person
     * can change, release and see taken by somebody else (hugmesh-generator#1123).
     */
    record Found(AdminBffInternalClient.Invite invite, boolean strong) {}

    private static final Found NO_INVITE =
            new Found(new AdminBffInternalClient.Invite(false, ""), false);

    private static final Found SERVER_INVITE =
            new Found(new AdminBffInternalClient.Invite(true, ""), true);

    /** A Discord user id: a decimal "snowflake", 17 to 20 digits. */
    static boolean looksLikeSnowflake(String s) {
        return s != null && s.matches("[0-9]{17,20}");
    }

    /**
     * Google: the verified email (strong). Discord: the immutable user id first (strong), then
     * the username (weak). A username that is itself a snowflake is never looked up as a
     * username: that handle can only be an id-keyed invite, and a person must not be able to
     * borrow someone else's by renaming themselves to the number. Last: a member of a Discord server
     * an admin opened for sign-up is invited too (hugmesh-generator#1669); such an invite names no account.
     */
    private Mono<Found> findInvite(OAuthProvider p, OAuthIdentityClient.Identity who) {
        if (p == OAuthProvider.GOOGLE) {
            String email = who.email();
            return email == null || email.isBlank() ? Mono.just(NO_INVITE)
                    : adminBff.invite(p.id(), email).map(inv -> new Found(inv, true));
        }
        Mono<Found> byId = adminBff.invite(p.id(), who.id()).map(inv -> new Found(inv, true));
        String name = who.username();
        Mono<Found> personal = name == null || name.isBlank() || looksLikeSnowflake(name) ? byId
                : byId.flatMap(f -> f.invite().invited() ? Mono.just(f)
                        : adminBff.invite(p.id(), name).map(inv -> new Found(inv, false)));
        return personal.flatMap(f -> f.invite().invited() ? Mono.just(f)
                : adminBff.discordServerMember(who.id()).map(yes -> yes ? SERVER_INVITE : NO_INVITE));
    }

    /**
     * The account an invited person signs in to. An invite that NAMES its user (provisioned
     * from the Studio's user row) is that account: created when it does not exist yet, linked
     * when it exists without a link, used as is when it is already linked to this id, and
     * refused ({@code taken}) when it is linked to someone else. An invite that names nobody
     * gets a name derived from the provider's profile; that name is only ever CREATED, never
     * linked to an account that already holds it (that would hand a stranger's account to
     * whoever has the matching provider name).
     */
    private Mono<ResponseEntity<Void>> account(OAuthProvider p, OAuthIdentityClient.Identity who,
                                               Found found, String host) {
        AdminBffInternalClient.Invite inv = found.invite();
        boolean named = inv.username() != null && !inv.username().isBlank();
        if (named && !found.strong()) {
            // An invite that names a specific account is only honoured when it is tied to the
            // person by an immutable key. A username-keyed one could be claimed by whoever
            // holds (or later takes) that Discord name: refuse it and say why in the log.
            log.warn("[oauth] the {} invite for account '{}' is keyed by a username, not the "
                    + "immutable id: refused (re-issue it under the provider id)", p.id(),
                    inv.username());
            return Mono.just(fail("not_invited", true));
        }
        String username = named ? inv.username() : usernameFor(p, who);
        if (username.isEmpty()) {
            return Mono.just(fail("taken", true));
        }
        String field = p.casdoorUserField();
        return casdoorUsers.linkOf(username, field)
                .flatMap(link -> claimAccount(link, username, field, who, named))
                .map(ok -> ok ? toProvider(p, OAuthStateCodec.Phase.SIGNIN, host)
                        : fail("taken", true))
                .onErrorResume(e -> Mono.just(fail(
                        e instanceof CasdoorUserClient.AlreadyExistsException ? "taken" : "failed",
                        true)));
    }

    /**
     * The Casdoor username a newly invited person gets: Discord's username, or the local part
     * of the verified Google email, folded to {@code [a-z0-9_-]}, at most 39 characters. Empty
     * when nothing usable is left or the name is reserved (the person is then told the name is
     * taken and an admin can create the account).
     */
    static String usernameFor(OAuthProvider p, OAuthIdentityClient.Identity who) {
        String base = p == OAuthProvider.DISCORD ? who.username()
                : who.email() == null ? "" : who.email().split("@", 2)[0];
        String folded = base == null ? "" : base.toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9_-]", "_").replaceAll("_+", "_")
                .replaceAll("^[_-]+|[_-]+$", "");
        if (folded.length() > 39) {
            folded = folded.substring(0, 39);
        }
        // the registry's own confusable rule (4dmin ~ admin) on top of the exact reserved
        // list; Casdoor's add-user webhook to signup-gate re-checks against existing names
        return folded.isEmpty() || ReservedNames.isReserved(folded)
                || UsernameSkeleton.isReservedConfusable(folded) ? "" : folded;
    }

    // ── the redirects ───────────────────────────────────────────────────────────────────
    private ResponseEntity<Void> toProvider(OAuthProvider p, OAuthStateCodec.Phase phase,
                                            String host) {
        return toProvider(p, codec.issue(p, phase, application, host, settings.stateTtl()), host);
    }

    /** Start a LINK round trip for the signed-in {@code account}. Package-private: used by LinkedAccountController. */
    ResponseEntity<Void> startLink(OAuthProvider p, String account, String host) {
        if (!settings.allows(host, p) || !codec.available()) {
            // A signed-in member goes back to the page they came from, not to the sign-in form.
            return redirect(linkReturn + (linkReturn.contains("?") ? "&" : "?") + "link=unavailable", false);
        }
        return toProvider(p, codec.issueLink(p, application, host, account, settings.stateTtl()), host);
    }

    private ResponseEntity<Void> toProvider(OAuthProvider p, OAuthStateCodec.State s, String host) {
        OAuthSettings.Client client = settings.client(p).orElseThrow();
        URI to = UriComponentsBuilder.fromUriString(client.authorize(p))
                .queryParam("response_type", "code")
                .queryParam("client_id", client.clientId())
                .queryParam("redirect_uri", callbackUrl(host, p))
                .queryParam("scope", p.scope())
                .queryParam("state", s.state())
                .encode().build().toUri();
        ResponseCookie c = ResponseCookie.from(OAuthStateCodec.COOKIE, codec.seal(s))
                .httpOnly(true).secure(secureCookie).sameSite("Lax")
                .path(OAuthStateCodec.COOKIE_PATH)
                .maxAge(settings.stateTtl()).build();
        return ResponseEntity.status(HttpStatus.FOUND).location(to)
                .header("Set-Cookie", c.toString()).build();
    }

    private ResponseEntity<Void> fail(String reason, boolean clearCookie) {
        return redirect(LOGIN + "?oauth=" + reason, clearCookie);
    }

    private ResponseEntity<Void> redirect(String to, boolean clearCookie) {
        ResponseEntity.BodyBuilder b = ResponseEntity.status(HttpStatus.FOUND).location(URI.create(to));
        if (clearCookie) {
            b.header("Set-Cookie", ResponseCookie.from(OAuthStateCodec.COOKIE, "")
                    .httpOnly(true).secure(secureCookie).sameSite("Lax")
                    .path(OAuthStateCodec.COOKIE_PATH).maxAge(0).build().toString());
        }
        return b.build();
    }

    /** The provider's redirect target on this host (registered on the provider's OAuth client). */
    static String callbackUrl(String host, OAuthProvider p) {
        return "https://" + host + "/bff/oauth/" + p.id() + "/callback";
    }

    /**
     * The request's {@code host[:port]} (the port only when it is not the scheme's default):
     * the callback URL and the state binding keep it, so a stack served on a non-default port
     * (the local compose stack's :9080) gets back to itself; the domain match drops it.
     */
    static String host(ServerWebExchange exchange) {
        URI u = exchange.getRequest().getURI();
        String h = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT);
        int port = u.getPort();
        return port > 0 && port != 443 && port != 80 && !h.isEmpty() ? h + ":" + port : h;
    }
}

package net.hugmesh.userbff.auth;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.json.JsonMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The INTERNAL service-to-service client to hugmesh-admin-bff, which OWNS the
 * account + bff_session tables. user-bff has NO account/session database of its own
 * (mutual db-denial NetworkPolicy with admin-bff), so every account/session operation
 * the SSO-login relocation needs is DELEGATED here over HTTP to admin-bff's internal
 * surface ({@code /bff/internal/**}, guarded by admin-bff's auth-core
 * {@code InternalTokenWebFilter}).
 *
 * <p>It targets the admin-bff #112 internal contract + the custody-stamp endpoint.
 * Until #112 lands and its method shapes are pinned for the flag-flip, this client
 * SHIPS FAIL-CLOSED-STUBBED: when the OIDC surface is disabled
 * ({@code app.bff.oidc.enabled=false}) the {@link WebClient} is {@code null} and every
 * call returns {@code Mono.error(...)} — NEVER a silent success that could let an
 * un-provisioned caller through. This mirrors the gated-stub shape of
 * {@code client.RevocationWriter} (null client ⇒ documented stub) while differing in
 * its FAILURE posture: a revocation write is best-effort and converges next tick, but
 * an account/session op on the login path is security-critical, so its stub ERRORS
 * rather than no-ops.
 *
 * <p>Outbound calls carry the {@code X-Internal-Token} stamp (configured on the
 * {@link WebClient} in {@link AdminBffInternalConfig}) so they satisfy admin-bff's
 * inbound {@code InternalTokenWebFilter}, and present this BFF's cluster-CA client cert
 * when {@code hugmesh.mtls.client.enabled=true} (see {@link AdminBffInternalConfig}).
 */
public class AdminBffInternalClient {

    private static final Logger log = LoggerFactory.getLogger(AdminBffInternalClient.class);

    /**
     * A provisioned account view (admin-bff is the source of truth).
     *
     * <p>{@code localpart} is the CANONICAL, collision-checked homeserver (Matrix/Mastodon)
     * username admin-bff persisted at registration/{@code ensureAccount} time (Liquibase
     * changeset 290, {@code account.localpart} — the account-takeover-by-collision fix).
     * Matrix/Mastodon-proxy callers MUST use this instead of deriving a candidate from a
     * Casdoor JWT claim ({@code preferred_username}/{@code sub}): two DIFFERENT accounts can
     * share the same JWT-claim-derived candidate (that is the exact bug this closes), but
     * admin-bff guarantees {@code localpart} is unique across every account it holds. May be
     * blank for a row that predates the column. A blank value here is expected to be
     * RARE/transient, not "absent forever": admin-bff self-heals it (still through the same
     * collision-checked resolver) the next time this account is read via a path that needs it
     * (e.g. {@code AuthController#provision}).
     *
     * <p>{@code mastodonLocalpart} (admin-bff Liquibase changeset 291) is the coarser
     * Mastodon/Akkoma fold ({@code [a-z0-9_]}, 30-cap) of {@code localpart}, with its OWN
     * UNIQUE constraint. The Mastodon-mint call sites ({@code MastodonProxyController}, the
     * media leg) read THIS field, not a client-side re-fold of {@code localpart}: two accounts
     * DISTINCT under the Matrix fold ({@code john.doe} vs {@code john-doe}) still collapse to
     * one Mastodon localpart, and the shared-service-password recover leg would let the second
     * take over the first — exactly the residual takeover 291 closes. {@code
     * @JsonIgnoreProperties(ignoreUnknown = true)} is added so a NEWER admin-bff that emits a
     * further account field can never break this consumer's parse (cross-repo deploy skew).
     *
     * <p>{@code issuer} (admin-bff Liquibase changeset 301) is the account's OWN Casdoor
     * issuer URI — the BRAND discriminator (the platform runs one Casdoor per brand), a
     * different axis entirely from {@code provider}, which is only the OAuth LOGIN provider
     * (google/discord/casdoor). It closes the multi-brand blocker documented on {@code
     * BffSessionAuthenticationWebFilter#singleTrustedIssuerOrNull}: without a brand-aware
     * field, a {@code bff_} session on a genuinely multi-issuer cluster could not resolve its
     * brand at all and every domain-scoped read/write failed closed.
     *
     * <p><b>NOTE it does NOT arrive on this record's own wire.</b> This view is deserialised
     * from {@code GET /bff/internal/accounts/{id}} ({@code AccountOut}), which carries no
     * issuer; the issuer lives on the SESSION-introspect body. {@link #resolveSession} folds
     * it in via {@link #withIssuer} — so it is populated on the session-auth path and blank
     * everywhere else (a plain {@link #getAccount} view legitimately has none). Blank is
     * ALWAYS a safe value: consumers must re-validate it against their own trusted set and
     * degrade to the pre-301 fail-closed behavior. Never trust it without that check.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AccountView(String id, String provider, String handle,
                              boolean registrationComplete, List<String> roles,
                              String localpart, String mastodonLocalpart, String issuer,
                              String displayName) {

        /**
         * Copy {@code roles} on the way IN. The {@link #roles()} accessor already copies on
         * the way OUT, but that alone leaves the FIELD aliased to the caller's list — a
         * caller that keeps its reference can still mutate this view's roles after it is
         * built, which for a ROLE carrier is an authorization-relevant leak. Null is
         * preserved (the accessor maps it to an empty list) so the wire shape is unchanged.
         */
        public AccountView {
            roles = roles == null ? null : List.copyOf(roles);
        }

        /**
         * Back-compat constructor for callers/tests that predate {@code displayName}: the
         * human-readable name defaults blank ("unknown" — the homeserver display-name
         * reconcile then does nothing). Jackson binds admin-bff's JSON through the CANONICAL
         * constructor, so an older admin-bff that omits the field still deserialises (null,
         * normalised to blank by the accessor).
         */
        public AccountView(String id, String provider, String handle, boolean registrationComplete,
                           List<String> roles, String localpart, String mastodonLocalpart,
                           String issuer) {
            this(id, provider, handle, registrationComplete, roles, localpart, mastodonLocalpart,
                    issuer, "");
        }

        /**
         * Back-compat constructor for callers/tests that predate the brand/issuer field
         * (admin-bff changeset 301): {@code issuer} defaults blank ("no brand known" — the
         * pre-301 shape, which makes the consumer fall back to {@code
         * singleTrustedIssuerOrNull}). Jackson deserialises admin-bff's {@code AccountOut}
         * JSON via the CANONICAL (8-arg) record constructor + component names — this extra
         * constructor is invisible to it, so the wire contract is unchanged.
         */
        public AccountView(String id, String provider, String handle, boolean registrationComplete,
                           List<String> roles, String localpart, String mastodonLocalpart) {
            this(id, provider, handle, registrationComplete, roles, localpart, mastodonLocalpart, "");
        }

        /**
         * Back-compat constructor for callers/tests that predate the Mastodon fold (changeset
         * 291): {@code mastodonLocalpart} defaults blank ("resolve it, never re-fold").
         */
        public AccountView(String id, String provider, String handle, boolean registrationComplete,
                           List<String> roles, String localpart) {
            this(id, provider, handle, registrationComplete, roles, localpart, "", "");
        }

        /**
         * Return a copy carrying {@code issuer} — the fold-in {@link #resolveSession} performs,
         * since the brand arrives on the session-introspect body while this view is hydrated
         * from the account-read endpoint. A null/blank issuer yields a blank field (the
         * pre-301 fail-closed shape), never null.
         */
        public AccountView withIssuer(String issuer) {
            return new AccountView(id, provider, handle, registrationComplete, roles,
                    localpart, mastodonLocalpart, issuer == null ? "" : issuer, displayName);
        }

        // Return a defensive copy so callers cannot mutate the internal list.
        @Override
        public List<String> roles() {
            return roles == null ? List.of() : List.copyOf(roles);
        }

        /** Never null — admin-bff's JSON always carries the field, but default defensively
         *  (blank, not the identity's raw handle) so a caller that forgets to check for
         *  blank never silently falls back to a JWT-claim-derived, un-collision-checked value. */
        @Override
        public String localpart() {
            return localpart == null ? "" : localpart;
        }

        /** Never null — the persisted Mastodon fold (changeset 291); blank means "not resolved
         *  yet" (an older admin-bff that does not emit it, or a pre-291 row), the same
         *  "resolve it, never re-fold" contract as {@link #localpart()}. */
        public String mastodonLocalpart() {
            return mastodonLocalpart == null ? "" : mastodonLocalpart;
        }

        /** Never null — the account's validated Casdoor issuer (the BRAND; admin-bff changeset
         *  301), folded in by {@link #resolveSession} from the session-introspect body. Blank
         *  means "no brand known": a legacy/off-path account row, an older admin-bff that does
         *  not emit the field, an issuer admin-bff did not trust, or simply a view obtained
         *  outside the session path. Blank MUST degrade to the pre-301 {@code
         *  singleTrustedIssuerOrNull} behavior — and a non-blank value is still only a HINT
         *  that the consumer re-validates against its own trusted set before use. */
        public String issuer() {
            return issuer == null ? "" : issuer;
        }

        /**
         * Never null — the account's human-readable name as admin-bff knows it (the Casdoor
         * login name, i.e. the id_token {@code name} claim, or the display name chosen at
         * registration). It sits next to {@link #localpart()} because it is the half the
         * localpart cannot carry: for a Casdoor account without an email the persisted
         * localpart is the Casdoor UUID, so a homeserver profile left at its default shows
         * {@code c18f905c-... 💕} instead of the username. {@code ServiceTokenBroker} writes this
         * value into the Matrix / Mastodon-Akkoma profile when that profile still carries a
         * default. Blank means "unknown" (an older admin-bff that does not emit the field) and
         * makes the reconcile a no-op, never a fallback to {@link #handle()}, which for exactly
         * the affected accounts IS the UUID.
         */
        @Override
        public String displayName() {
            return displayName == null ? "" : displayName;
        }
    }

    /** A freshly-minted opaque {@code bff_} session token from admin-bff. */
    public record SessionView(String token, String accountId) {}

    /** The fields of admin-bff's {@code GET /bff/internal/session/introspect} body this
     *  client consumes. {@code id} resolves the account (then re-fetched in full for its
     *  {@code handle}, absent here); {@code status} + {@code mfaSatisfied} are live,
     *  session-scoped facts that the account view does NOT carry — kept so the session
     *  bridge can deny a suspended/banned session and grant {@code MFA_SATISFIED} (see
     *  {@link #resolveSession}). Unknown fields ignored; a {@code null} status stays {@code
     *  null} (it is NOT defaulted to {@code "active"}) so the session filter's allow-list
     *  refuses it. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    private record SessionIntrospect(String id, String status, boolean mfaSatisfied, String issuer) {
        SessionIntrospect {
            // Changeset 301: the account's brand. NULLABLE on the wire by design — an older
            // admin-bff omits it entirely, and a current one emits null for a legacy/off-path
            // row or an issuer it did not trust. Normalise to blank so the fold-in and the
            // downstream trusted-set check never see null; blank == "no brand known" == the
            // pre-301 fail-closed shape.
            if (issuer == null) issuer = "";
        }
    }

    /** A resolved {@code bff_} session: the owning account view PLUS the two live,
     *  session-scoped facts the introspect body carries that {@link AccountView} does not
     *  ({@code status} — active/suspended/banned, live-checked server-side; {@code
     *  mfaSatisfied} — this session's MFA step-up state). Returned by {@link
     *  #resolveSession} for the session-auth bridge; the plain {@link #getAccountBySession}
     *  refuses any session that is not active and returns only the account. */
    public record SessionResolution(AccountView account, String status, boolean mfaSatisfied) {}

    /** Body of admin-bff's {@code GET /bff/internal/domain-capabilities/{domain}/{capability}}. */
    public record CapabilityView(boolean active) {}

    /** Decoder for the session-introspect body: rejects a duplicate key instead of letting the
     *  last one win (see {@link #resolveSession}). */
    private static final JsonMapper INTROSPECT_READER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    /** Null unless app.bff.oidc.enabled=true — when null every call is a fail-closed
     *  stub (Mono.error), so a disabled surface can never silently authenticate. */
    private final WebClient http;

    public AdminBffInternalClient(WebClient http) {
        this.http = http;
    }

    /** Whether the live admin-bff internal client is wired (vs. the fail-closed stub). */
    public boolean enabled() {
        return http != null;
    }

    /**
     * Ensure an account exists for {@code (provider, handle)} — admin-bff creates it on
     * first sight (account writes go through admin-bff's AccountStore / Casdoor mgmt API,
     * NEVER a direct casdoor-pg write) and returns the canonical view either way.
     */
    public Mono<AccountView> ensureAccount(String provider, String handle) {
        if (http == null) {
            return stub("ensureAccount");
        }
        return http.post().uri("/bff/internal/accounts/ensure")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("provider", provider, "handle", handle))
                .retrieve()
                .bodyToMono(AccountView.class);
    }

    /**
     * Whether a per-domain capability is ACTIVE (superadmin-granted AND domain-admin-enabled,
     * with the global kill-switch honored) — admin-bff's two-key {@code domain_capability}
     * read ({@code GET /bff/internal/domain-capabilities/{domain}/{capability}}, always 200
     * {@code {"active": bool}}). Same fail-closed stub semantics as every other call here:
     * with the surface dark this errors, and the caller (the mesh-device claim gate) maps
     * ANY error to deny.
     */
    public Mono<Boolean> domainCapabilityActive(String domain, String capability) {
        if (http == null) {
            return stub("domainCapabilityActive");
        }
        return http.get()
                .uri("/bff/internal/domain-capabilities/{domain}/{capability}", domain, capability)
                .retrieve()
                .bodyToMono(CapabilityView.class)
                .map(CapabilityView::active);
    }

    /**
     * One mesh user as admin-bff's member directory returns it (no e-mail, by construction), with the card
     * user-bff adds from the person's own profile (hugmesh-generator#1565, phase 1): their display name,
     * pronouns and spoken name as they set them, their picture ({@code avatarUrl}, the public avatar route,
     * null without one) and their card page ({@code cardUrl}, null unless they turned it on). admin-bff
     * sends none of the card fields; they are null until user-bff fills them.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record MeshUserView(String username, String matrixLocalpart, String domain, String roleGroup, String subject,
                               String identity, String displayName, String pronouns, String screenReaderName,
                               String avatarUrl, String cardUrl) {

        /** A row with no card yet (admin-bff's own shape). */
        public MeshUserView(String username, String matrixLocalpart, String domain, String roleGroup, String subject,
                            String identity) {
            this(username, matrixLocalpart, domain, roleGroup, subject, identity, null, null, null, null, null);
        }
    }

    private static final org.springframework.core.ParameterizedTypeReference<List<MeshUserView>> MESH_USERS_TYPE =
            new org.springframework.core.ParameterizedTypeReference<>() {};

    /**
     * The member directory read ({@code GET /bff/internal/directory/search}): registered accounts whose
     * name matches {@code q}, within {@code domain} (the caller's own, from their validated JWT), or every
     * domain when {@code superadmin}. admin-bff applies the scope, the cap and the minimum length; this
     * only carries them. Same fail-closed stub semantics as every call here: surface dark, this errors.
     */
    public Mono<List<MeshUserView>> searchMeshUsers(String domain, boolean superadmin, String q, int limit) {
        if (http == null) {
            return stub("searchMeshUsers");
        }
        return http.get()
                .uri(b -> b.path("/bff/internal/directory/search")
                        .queryParam("q", q)
                        .queryParam("limit", limit)
                        .queryParam("domain", domain == null ? "" : domain)
                        .queryParam("superadmin", superadmin)
                        .build())
                .retrieve()
                .bodyToMono(MESH_USERS_TYPE)
                .defaultIfEmpty(List.of());
    }

    /**
     * Exact-name lookup ({@code GET /bff/internal/directory/lookup}) for a panel labelling people it already
     * has (a friends list); same scope, same fail-closed stub semantics as {@link #searchMeshUsers}.
     */
    public Mono<List<MeshUserView>> lookupMeshUsers(String domain, boolean superadmin, List<String> names) {
        if (http == null) {
            return stub("lookupMeshUsers");
        }
        return http.get()
                .uri(b -> b.path("/bff/internal/directory/lookup")
                        .queryParam("names", names)
                        .queryParam("domain", domain == null ? "" : domain)
                        .queryParam("superadmin", superadmin)
                        .build())
                .retrieve()
                .bodyToMono(MESH_USERS_TYPE)
                .defaultIfEmpty(List.of());
    }

    /** What theme a member gets and may pick, as admin-bff's theme policy resolves it (#1583). */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ThemeResolution(String theme, boolean forced, String source, boolean allowedAll,
                                  List<String> allowed) {
        public ThemeResolution {
            allowed = allowed == null ? List.of() : List.copyOf(allowed);
        }

        @Override
        public List<String> allowed() {
            return List.copyOf(allowed);
        }

        /** May this member pick {@code theme}? A forced theme is the only one allowed. */
        public boolean permits(String candidate) {
            if (forced) {
                return theme != null && theme.equals(candidate);
            }
            return allowedAll || allowed.contains(candidate);
        }
    }

    /**
     * The theme policy for a member ({@code GET /bff/internal/theme-policy/resolve}). {@code domain}
     * and {@code roles} come from the caller's VALIDATED JWT, never from the browser. Same fail-closed
     * stub semantics as every call here.
     */
    public Mono<ThemeResolution> themePolicy(String domain, List<String> rolesMostPrivilegedFirst,
                                            String member, String pick, String platformDefault) {
        if (http == null) {
            return stub("themePolicy");
        }
        return http.get()
                .uri(b -> b.path("/bff/internal/theme-policy/resolve")
                        .queryParam("domain", domain == null ? "" : domain)
                        .queryParam("roles", String.join(",", rolesMostPrivilegedFirst))
                        .queryParamIfPresent("member", java.util.Optional.ofNullable(member))
                        .queryParamIfPresent("pick", java.util.Optional.ofNullable(pick))
                        .queryParam("platform", platformDefault)
                        .build())
                .retrieve()
                .bodyToMono(ThemeResolution.class);
    }

    private static final org.springframework.core.ParameterizedTypeReference<Map<String, Object>>
            APPEARANCE_DEFAULT_TYPE = new org.springframework.core.ParameterizedTypeReference<>() {};

    /**
     * A domain's admin-set look default for one remote ({@code mastodon} or {@code matrix};
     * {@code GET /bff/internal/appearance-default/{remote}}, hugmesh-generator#1582). An empty map
     * means no admin default. {@code domain} comes from the caller's VALIDATED JWT. Same
     * fail-closed stub semantics as every call here.
     */
    public Mono<Map<String, Object>> appearanceDefault(String remote, String domain) {
        if (http == null) {
            return stub("appearanceDefault");
        }
        return http.get()
                .uri(b -> b.path("/bff/internal/appearance-default/{remote}")
                        .queryParam("domain", domain == null ? "" : domain)
                        .build(remote))
                .retrieve()
                .bodyToMono(APPEARANCE_DEFAULT_TYPE)
                .defaultIfEmpty(Map.of());
    }

    /**
     * The visibility answer for the member directory: whether the member hid themselves (admin-bff's
     * answer), and whether their domain lets members be found at all ({@code domainSearchOn}, filled by
     * user-bff; null when it could not be told, as for a superadmin, who belongs to no one domain's search).
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record DirectoryVisibility(boolean hidden, Boolean domainSearchOn) {

        /** admin-bff's own shape: the member's switch only. */
        public DirectoryVisibility(boolean hidden) {
            this(hidden, null);
        }
    }

    /** Whether a domain's members can be found by name (admin-bff's answer). */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record DirectoryDiscovery(boolean enabled) {
    }

    /**
     * Can members of {@code domain} be found by name ({@code GET /bff/internal/directory/discovery}).
     * {@code domain} is the caller's own, from their validated JWT. Same fail-closed stub semantics.
     */
    public Mono<DirectoryDiscovery> directoryDiscovery(String domain) {
        if (http == null) {
            return stub("directoryDiscovery");
        }
        return http.get()
                .uri(b -> b.path("/bff/internal/directory/discovery").queryParam("domain", domain).build())
                .retrieve()
                .bodyToMono(DirectoryDiscovery.class);
    }

    /**
     * A member hides from, or returns to, the member directory search ({@code PUT
     * /bff/internal/directory/visibility}). {@code sub} is the caller's own Casdoor subject, taken by the
     * controller from their validated JWT. Same fail-closed stub semantics as every call here.
     */
    public Mono<DirectoryVisibility> setDirectoryHidden(String sub, boolean hidden) {
        if (http == null) {
            return stub("setDirectoryHidden");
        }
        return http.put()
                .uri("/bff/internal/directory/visibility")
                .bodyValue(java.util.Map.of("sub", sub, "hidden", hidden))
                .retrieve()
                .bodyToMono(DirectoryVisibility.class);
    }

    /** Whether the member is hidden from the directory search. */
    public Mono<DirectoryVisibility> directoryVisibility(String sub) {
        if (http == null) {
            return stub("directoryVisibility");
        }
        return http.get()
                .uri(b -> b.path("/bff/internal/directory/visibility").queryParam("sub", sub).build())
                .retrieve()
                .bodyToMono(DirectoryVisibility.class);
    }

    /** Fetch the account view by id (e.g. after resolving a session). */
    public Mono<AccountView> getAccount(String accountId) {
        if (http == null) {
            return stub("getAccount");
        }
        return http.get().uri("/bff/internal/accounts/{id}", accountId)
                .retrieve()
                .bodyToMono(AccountView.class);
    }

    /**
     * Resolve the account view from an opaque {@code bff_} SESSION token (the {@code /me} +
     * {@code /session} hydrate path). The session token is NOT an account id — it must be
     * introspected first: admin-bff's {@code GET /bff/internal/session/introspect} maps the
     * {@code Authorization: Bearer bff_<token>} to its owning account, and we then fetch that
     * account's full view (which carries {@code handle}, absent from the introspect body) by id.
     *
     * <p>This replaces the earlier {@code getAccount(sessionToken)} bug: a session token
     * ({@code bff_}+random) is never an account primary key ({@code provider:handle}), so
     * {@code GET /bff/internal/accounts/{bff_token}} always 404'd — every {@code /bff/me} and
     * {@code /bff/session} call failed (masked while the surface shipped dark). Fail-closed
     * stub when the OIDC surface is disabled, exactly like the other calls. Unknown/expired
     * session ⇒ admin-bff 401 (propagated), never a fabricated view.
     *
     * <p>Only an {@code active} session yields a view ({@link SessionStatusPolicy}); a
     * suspended, banned, missing or unknown status is a 403 {@link ResponseStatusException}
     * whose reason is a constant. Callers that need the status itself use
     * {@link #resolveSession}.
     */
    public Mono<AccountView> getAccountBySession(String bffToken) {
        return resolveSession(bffToken).map(resolution -> {
            SessionStatusPolicy.Verdict verdict = SessionStatusPolicy.classify(resolution.status());
            if (verdict != SessionStatusPolicy.Verdict.ACTIVE) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "account-" + verdict.reason());
            }
            return resolution.account();
        });
    }

    /**
     * Resolve a {@code bff_} SESSION token to its account view AND the two live,
     * session-scoped facts ({@code status}, {@code mfaSatisfied}) the introspect body
     * carries but {@link AccountView} does not — for the session-auth bridge, which must
     * deny a suspended/banned session and grant {@code MFA_SATISFIED}. Same two-hop shape
     * {@link #getAccountBySession} always used (introspect resolves token → account id +
     * status/mfa; {@code getAccount(id)} then fetches the full view for its {@code handle},
     * absent from the introspect body), just no longer discarding status/mfa on the way.
     *
     * <p>Unknown/expired (or non-bff) session ⇒ admin-bff introspect 401, surfaced AS a
     * 401 {@link ResponseStatusException} (so the caller returns "no session" instead of a
     * bare 500 from the raw {@link WebClientResponseException}). Fail-closed stub when the
     * OIDC surface is disabled, exactly like the other calls.
     */
    public Mono<SessionResolution> resolveSession(String bffToken) {
        if (http == null) {
            return stub("resolveSession");
        }
        return http.get().uri("/bff/internal/session/introspect")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + bffToken)
                .retrieve()
                // Read the body as text and decode it with duplicate-key detection on: by default
                // Jackson keeps the LAST of two "status" keys, so {"status":"suspended",
                // "status":"active"} would read as active. Two values for one field is an
                // ambiguous status and fails closed (decode error), like any malformed body.
                .bodyToMono(String.class)
                .map(body -> INTROSPECT_READER.readValue(body, SessionIntrospect.class))
                // Changeset 301: fold the account's brand (issuer) from the INTROSPECT body into
                // the account view — getAccount() reads /bff/internal/accounts/{id}, whose
                // AccountOut carries no issuer, so this is the only place the two halves meet.
                // Absent/blank (older admin-bff, legacy row, untrusted issuer) stays blank and
                // the synthetic-Jwt filter degrades to its pre-301 single-issuer fallback.
                .flatMap(intro -> getAccount(intro.id())
                        .map(account -> new SessionResolution(
                                account.withIssuer(intro.issuer()), intro.status(), intro.mfaSatisfied())))
                .onErrorMap(WebClientResponseException.Unauthorized.class,
                        e -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "unknown or expired session"));
    }

    /**
     * Swap an opaque {@code bff_} SESSION token for the INTERNAL custody Casdoor JWT
     * (admin-bff {@code POST /bff/internal/session/exchange}, body {@code {"token": …}},
     * response {@code {"bearer": <jwt>}}). This is the SAME back-channel the gateway's own
     * {@code BffJwtExchangeWebFilter} uses; user-bff calls it to obtain a REAL, forwardable
     * bearer for a native-login caller, whose SecurityContext principal is the SYNTHETIC
     * (non-forwardable) Jwt {@code BffSessionAuthenticationWebFilter} builds — so the
     * downstream federation-api / homeserver-proxy legs authenticate as the actual user
     * instead of going out credential-less (which federation-api rejects 401).
     *
     * <p>admin-bff's exchange endpoint carries a fail-closed suspension gate (a
     * suspended/banned session's swap is refused 403), so this never mints a usable bearer
     * for a curtailed account. The returned JWT is a live bearer credential and must only
     * be forwarded to a trusted in-mesh service over the same mTLS transport, never handed
     * to the browser.
     *
     * <p>Fail-closed stub when the OIDC surface is disabled. Any non-2xx (unknown/expired
     * session 404, suspended 403, custody disabled 503) propagates as the raw error so the
     * caller can decide NOT to forward (the forwarding filter treats any failure as "send
     * no bearer" — fail-closed downstream).
     */
    public Mono<String> exchangeSession(String bffToken) {
        if (http == null) {
            return stub("exchangeSession");
        }
        return http.post().uri("/bff/internal/session/exchange")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("token", bffToken))
                .retrieve()
                .bodyToMono(EXCHANGE_RESPONSE_TYPE)
                .flatMap(body -> {
                    String bearer = body == null ? null : body.get("bearer");
                    return (bearer == null || bearer.isBlank())
                            ? Mono.error(new IllegalStateException("exchange returned no bearer"))
                            : Mono.just(bearer);
                });
    }

    private static final org.springframework.core.ParameterizedTypeReference<Map<String, String>>
            EXCHANGE_RESPONSE_TYPE = new org.springframework.core.ParameterizedTypeReference<>() {};

    /** Mark the account's registration as complete (the post-profile step). */
    public Mono<AccountView> completeAccount(String accountId) {
        if (http == null) {
            return stub("completeAccount");
        }
        return http.post().uri("/bff/internal/accounts/{id}/complete", accountId)
                .retrieve()
                .bodyToMono(AccountView.class);
    }

    /**
     * Whether {@code (provider, handle)} is allowed to register/log in (admin-bff owns
     * the allowlist). Fail-closed: the stub errors rather than returning {@code true}.
     *
     * <p><b>This decode was wrong and made EVERY live call a 500</b> until this commit —
     * defect 1 of hugmesh-user-bff-api#13, and the reason
     * {@code LegacyPathParityController}'s two {@code /bff/register/*} handlers list it as a
     * blocker. It read the body as {@code bodyToMono(Boolean.class)}; admin-bff's
     * {@code InternalAccountController#allowlist} returns {@code invited.map(b ->
     * Map.of("invited", b))}, i.e. the JSON OBJECT {@code {"invited":true}}. Measured against
     * that exact body with a stub {@code ExchangeFunction} on this box:
     *
     * <pre>
     * org.springframework.core.codec.DecodingException: JSON decoding error:
     *   Cannot deserialize value of type `java.lang.Boolean`
     *   from Object value (token `JsonToken.START_OBJECT`)
     * </pre>
     *
     * <p>It failed CLOSED (the error propagates, no account is created), so this was a 500 and
     * never a bypass — but the gate could not be evaluated at all. Now decoded as the object
     * admin-bff emits, reading the {@code invited} key and failing CLOSED ({@code false}) when
     * the key or the whole body is absent — the same shape {@link #accountNamespaces} uses for
     * the same class of bug.
     *
     * <p><b>NOT fixed here: defect 2 of #13.</b> {@code SsoAuthController#register} calls this
     * with provider {@code "email"}, which admin-bff's allowlist switch answers
     * {@code 400 "unknown provider"} — that is a behaviour change to a pre-auth mutating
     * endpoint plus an undecided product question (whether that account should then be keyed
     * {@code google:} or {@code casdoor:}), so it stays on #13. The providers admin-bff
     * understands here are exactly {@code google} and {@code discord}.
     */
    public Mono<Boolean> allowlistCheck(String provider, String handle) {
        if (http == null) {
            return stub("allowlistCheck");
        }
        return http.get().uri("/bff/internal/allowlist/{provider}/{handle}", provider, handle)
                .retrieve()
                .bodyToMono(ALLOWLIST_RESPONSE_TYPE)
                .map(body -> {
                    Boolean invited = body == null ? null : body.get("invited");
                    return Boolean.TRUE.equals(invited);
                })
                .defaultIfEmpty(Boolean.FALSE);
    }

    /**
     * One invite as the OAuth sign-up leg reads it (hugmesh-generator#1107): whether the
     * handle is invited, and the Casdoor username the invite was written for, when admin-bff
     * says (an invite provisioned from the Studio's user row names its user). The username is
     * read when present and empty otherwise: admin-bff's allowlist answers
     * {@code {"invited": bool}} today, and the OAuth leg then derives a name itself.
     */
    public record Invite(boolean invited, String username) {}

    /** {@link #allowlistCheck}, keeping the optional {@code username} of the answer. */
    public Mono<Invite> invite(String provider, String handle) {
        if (http == null) {
            return stub("invite");
        }
        return http.get().uri("/bff/internal/allowlist/{provider}/{handle}", provider, handle)
                .retrieve()
                .bodyToMono(INVITE_RESPONSE_TYPE)
                .map(body -> {
                    Object invited = body == null ? null : body.get("invited");
                    Object username = body == null ? null : body.get("username");
                    return new Invite(Boolean.TRUE.equals(invited),
                            username == null ? "" : username.toString().trim());
                })
                .defaultIfEmpty(new Invite(false, ""));
    }

    /**
     * Who on Discord can read the channel behind a Matrix room. Empty when the room has no channel or this mesh has
     * no bridge (also from an admin-bff that does not know the question yet). The caller checks who may ask.
     */
    public Mono<Map<String, Object>> discordRoomPeople(String roomId) {
        if (http == null) {
            return stub("discordRoomPeople");
        }
        return http.get().uri(b -> b.path("/bff/internal/discord-room-people").queryParam("room", "{room}").build(roomId))
                .exchangeToMono(r -> r.statusCode().is2xxSuccessful()
                        ? r.bodyToMono(new org.springframework.core.ParameterizedTypeReference<Map<String, Object>>() { })
                        : r.releaseBody().then(r.statusCode().value() == 404 ? Mono.empty()
                                : Mono.error(new IllegalStateException("admin-bff answered " + r.statusCode().value()))));
    }

    /**
     * Is this Discord user a member of a Discord server an admin opened for sign-up? {@code userId} must be the id
     * Discord returned for the person, never one they typed: Discord ids are public. Anything but a clear yes
     * (an admin-bff without this endpoint, a bridge that does not answer) is a no.
     */
    public Mono<Boolean> discordServerMember(String userId) {
        if (http == null) {
            return stub("discordServerMember");
        }
        return http.get().uri("/bff/internal/discord-members/{id}", userId)
                .retrieve()
                .bodyToMono(ALLOWLIST_RESPONSE_TYPE)
                .map(body -> Boolean.TRUE.equals(body.get("invited")))
                .onErrorResume(e -> {
                    log.warn("[oauth] could not ask whether a person is in an open Discord server: {}", e.toString());
                    return Mono.just(false);
                })
                .defaultIfEmpty(false);
    }

    private static final org.springframework.core.ParameterizedTypeReference<Map<String, Object>>
            INVITE_RESPONSE_TYPE = new org.springframework.core.ParameterizedTypeReference<>() {};

    /** The {@code {"invited": bool}} body shape of admin-bff's allowlist read. */
    private static final org.springframework.core.ParameterizedTypeReference<Map<String, Boolean>>
            ALLOWLIST_RESPONSE_TYPE = new org.springframework.core.ParameterizedTypeReference<>() {};

    /** Mint a fresh opaque {@code bff_} session for the account; admin-bff persists the
     *  bff_session row (user-bff never writes that DB). */
    public Mono<SessionView> createSession(String accountId) {
        if (http == null) {
            return stub("createSession");
        }
        return http.post().uri("/bff/internal/sessions")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("accountId", accountId))
                .retrieve()
                .bodyToMono(SessionView.class);
    }

    /**
     * Record one usage event on admin-bff's OWN {@code UsageService} — admin-bff's
     * {@code POST /bff/internal/usage} (decision 55, hugmesh-admin-bff-api#85, landed as PR
     * #104 / {@code 86cdf79}). This is the leg that makes a registration performed through
     * user-bff appear in admin-bff's usage table: admin-bff's {@code AuthController} records
     * its own registrations as {@code usage.record(handle, account.roles(), "register")},
     * and this endpoint is a straight pass-through to that same three-argument call.
     *
     * <p><b>The wire contract, as measured on admin-bff (PR #104's corrected block):</b>
     * JSON body {@code {"handle", "roles", "action"}}; {@code handle} and {@code action} are
     * {@code @NotBlank} (400 otherwise); {@code roles} is optional and MUST be admin-bff's
     * LOWERCASE {@code Account.roles} dialect ({@code "user"}/{@code "admin"}) — a Spring
     * {@code "ROLE_ADMIN"} spelling is silently tagged {@code user}, so the caller passes
     * {@link AccountView#roles()} VERBATIM, which is exactly that dialect (admin-bff's
     * {@code AccountOut.of} copies {@code a.roles()} unchanged). {@code 204} on a well-formed
     * call, sent AFTER the usage write settles (Kafka produce, bounded by the producer's
     * {@code max.block.ms}); a 5xx is retryable (an append — a retry can only add a duplicate
     * row, never break one).
     *
     * <p>Errors PROPAGATE here, as on every other call in this client; whether the failure
     * reaches the end user is the CALLER's policy. {@code LegacyPathParityController} fires it
     * fire-and-forget (admin-bff's own {@code .subscribe()} idiom), so a usage outage never
     * fails a registration. A null {@code roles} is sent as an empty list ({@code Map.of}
     * refuses null values, and admin-bff treats omitted/null/empty identically). Fail-closed
     * stub when the OIDC surface is dark, exactly like the other calls.
     */
    public Mono<Void> recordUsage(String handle, List<String> roles, String action) {
        if (http == null) {
            return stub("recordUsage");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("handle", handle);
        body.put("roles", roles == null ? List.of() : List.copyOf(roles));
        body.put("action", action);
        return http.post().uri("/bff/internal/usage")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body)
                .retrieve()
                .toBodilessEntity()
                .then();
    }

    /** Revoke (delete) a session by its opaque token — the {@code /sessionOut} leg. */
    public Mono<Void> deleteSession(String token) {
        if (http == null) {
            return stub("deleteSession");
        }
        return http.delete().uri("/bff/internal/sessions/{token}", token)
                .retrieve()
                .toBodilessEntity()
                .then();
    }

    /**
     * The account's granted namespace names (the {@code /me/namespaces} leg) — admin-bff's
     * {@code GET /bff/internal/accounts/{id}/namespaces}, whose body is
     * {@code {"namespaces": ["wiki", "forum", ...]}} (a JSON OBJECT wrapping a string array,
     * built by {@code InternalAccountController#namespaces} as
     * {@code Map.of("namespaces", accounts.namespacesFor(a))}).
     *
     * <p><b>This decode was wrong and failed SILENTLY until 2026-09-16.</b> It read the body
     * as {@code bodyToFlux(NamespaceView.class)} — a {@code (grantee, namespace)} record shape
     * admin-bff has never emitted on this route. Measured against the real body
     * {@code {"namespaces":["wiki","forum"]}} it did not throw: it produced the single element
     * {@code [NamespaceView[grantee=null, namespace=null]]}, i.e. "this account holds exactly
     * one grant, to a null namespace". A caller would have rendered one bogus grant and lost
     * every real one, with no error anywhere. The {@code NamespaceView} record is deleted with
     * the decode — it described a wire shape that does not exist, and nothing else referenced it.
     *
     * <p>Fails CLOSED on a missing/absent {@code namespaces} key (empty list, never null), and
     * the returned list is an immutable copy. Same fail-closed stub as every other call here
     * when the OIDC surface is dark.
     */
    public Mono<List<String>> accountNamespaces(String accountId) {
        if (http == null) {
            return stub("accountNamespaces");
        }
        return http.get().uri("/bff/internal/accounts/{id}/namespaces", accountId)
                .retrieve()
                .bodyToMono(NAMESPACES_RESPONSE_TYPE)
                .map(body -> {
                    List<String> ns = body == null ? null : body.get("namespaces");
                    return ns == null ? List.<String>of() : List.copyOf(ns);
                })
                .defaultIfEmpty(List.of());
    }

    /** The {@code {"namespaces": [...]}} body shape of admin-bff's account-namespaces read. */
    private static final org.springframework.core.ParameterizedTypeReference<Map<String, List<String>>>
            NAMESPACES_RESPONSE_TYPE = new org.springframework.core.ParameterizedTypeReference<>() {};

    /**
     * Stamp the encrypted OIDC custody blobs onto admin-bff's bff_session row. The
     * access/refresh tokens are AES-256-GCM-encrypted by {@link
     * net.hugmesh.authcore.casdoor.BffCustodyCipher} on THIS side BEFORE the
     * call, so only opaque ciphertext crosses the wire and lands in admin-bff's
     * columns — user-bff never writes that DB, and a plaintext token is never stored
     * (the boot guard refuses {@code oidc.enabled} with a blank custody key).
     */
    public Mono<Void> stampCustody(String sessionToken, String encAccess, String encRefresh,
                                   long expiresInSeconds) {
        if (http == null) {
            return stub("stampCustody");
        }
        // encRefresh is nullable (Casdoor may return no refresh_token), so a null-tolerant
        // map is required — Map.of throws NPE on a null value. A LinkedHashMap keeps a
        // null encRefresh as an explicit JSON null, matching admin-bff's nullable column.
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("sessionToken", sessionToken);
        body.put("encAccess", encAccess);
        body.put("encRefresh", encRefresh);
        body.put("expiresInSeconds", expiresInSeconds);
        return http.post().uri("/bff/internal/custody/stamp")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body)
                .retrieve()
                .toBodilessEntity()
                .then();
    }

    /**
     * The documented fail-closed stub: the OIDC surface is disabled (or admin-bff is
     * unreachable), so the call is rejected rather than silently succeeding. Logs at
     * debug (no token/PII) and errors with an {@link IllegalStateException}.
     */
    private <T> Mono<T> stub(String op) {
        log.debug("[admin-bff-internal] (stub) '{}' refused — internal client disabled "
                + "(app.bff.oidc.enabled=false); fail-closed, no account/session op performed", op);
        return Mono.error(new IllegalStateException(
                "admin-bff internal client disabled (app.bff.oidc.enabled=false): " + op));
    }
}

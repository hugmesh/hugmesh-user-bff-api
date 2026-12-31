package net.hugmesh.userbff.profile;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Reactive wrapper around the Casdoor IdP "change my own credentials" surface.
 * Password + email are owned by Casdoor (the identity provider), NOT by this BFF's
 * {@code user_profile} table, so a self-service password/email change must go to
 * Casdoor — the BFF never stores credentials.
 *
 * <p>✅ CONFIRMED Casdoor endpoints — live-verified 2026-07 against the running
 * compose-stack Casdoor ({@code casbin/casdoor}, Basic client-credential auth,
 * seeded org {@code hugmesh}):
 * <ul>
 *   <li>password: {@code POST /api/set-password}, body MUST be
 *       {@code application/x-www-form-urlencoded} with fields {@code userOwner},
 *       {@code userName}, {@code oldPassword}, {@code newPassword}. A JSON body of
 *       the same fields is REJECTED ({@code {"status":"error","msg":"The user: /
 *       doesn't exist"}} — Casdoor reads only the form). {@code oldPassword} IS
 *       verified even under admin/client-credential Basic auth (wrong old →
 *       {@code status:"error"}, {@code msg:"password or code is incorrect, you
 *       have N remaining chances"}). Success → {@code {"status":"ok"}}.</li>
 *   <li>email: {@code POST /api/update-user?id=<org>/<name>&columns=email} with a
 *       PARTIAL user object {@code {owner,name,email}}. The {@code columns=email}
 *       param is REQUIRED for the partial shape: without it Casdoor validates the
 *       body as a FULL user object and rejects it ({@code {"status":"error",
 *       "msg":"Display name cannot be empty"}}). With it only the email column is
 *       written and every other field is preserved (live-verified). Success →
 *       {@code {"status":"ok","data":"Affected"}}. (Casdoor has no narrower
 *       "set-email" call; the verification flow via
 *       {@code /api/send-verification-code} + {@code /api/verify-code} remains the
 *       production hardening path.)</li>
 * </ul>
 *
 * <p>Auth (live-verified): BOTH the service client-credential Basic auth (what
 * {@code CasdoorUserConfig} wires) and the caller's own password-grant bearer are
 * accepted for the caller's OWN user; a user bearer aimed at ANOTHER user gets
 * {@code "Unauthorized operation"}. The BFF's JWT-claim-derived {@code username}
 * (the token's {@code preferred_username} — Casdoor's login name — never a request
 * field) plus Casdoor's own oldPassword check keep the service credential from
 * being a cross-user escalation on the password path.
 *
 * <p>GATING: the actual HTTP call remains OFF by default (a configured
 * {@link WebClient} is only present when {@code casdoor.account.enabled=true}).
 * When disabled the reactive flow is still fully wired: the controller -> service
 * -> this client chain runs and returns a "queued" acknowledgement WITHOUT a live
 * Casdoor write. The HTTP shapes below are the live-confirmed ones (see README).
 */
public class CasdoorUserClient {

    private static final Logger log = LoggerFactory.getLogger(CasdoorUserClient.class);

    /** Null unless casdoor.account.enabled=true — when null every call is a documented no-op stub. */
    private final WebClient http;
    private final String organization;

    public CasdoorUserClient(WebClient http, String organization) {
        this.http = http;
        this.organization = organization;
    }

    public boolean enabled() { return http != null; }

    /**
     * Change the caller's OWN Casdoor password. {@code username} MUST be the caller's
     * Casdoor USERNAME derived from the validated JWT by the caller (the
     * {@code preferred_username} claim — NEVER the JWT {@code sub}, which in this
     * platform is the Casdoor UUID on a real Casdoor JWT and the composite
     * {@code provider:handle} account id on a bff_-session synthetic principal, and
     * never a request field) — so a user can only change their own credential.
     * Casdoor additionally verifies {@code oldPassword} server-side even for
     * admin-credential callers (live-verified), so a compromised BFF credential
     * alone cannot rotate a password without the current one.
     *
     * <p>ERRORS PROPAGATE: Casdoor answers HTTP 200 with {@code {"status":"error",
     * "msg":...}} on a refused change (wrong oldPassword, unknown user, policy).
     * That is surfaced as a 400 {@link ApiException} carrying Casdoor's message —
     * never swallowed into a success acknowledgement (the pre-fix behaviour logged a
     * warning and completed OK, so the UI reported success while the password never
     * changed).
     */
    public Mono<Void> changePassword(String username, String oldPassword, String newPassword) {
        if (http == null) {
            log.info("[casdoor-user] (stub) password change for {}/{} — wired but Casdoor write disabled "
                    + "(casdoor.account.enabled=false)", organization, username);
            return Mono.empty();
        }
        // Casdoor reads set-password ONLY from the urlencoded form (a JSON body of
        // the same fields is rejected — live-verified), so this MUST stay fromFormData.
        return http.post()
                .uri("/api/set-password")
                .body(BodyInserters.fromFormData(form(Map.of(
                        "userOwner", organization,
                        "userName", username,
                        "oldPassword", oldPassword == null ? "" : oldPassword,
                        "newPassword", newPassword == null ? "" : newPassword))))
                .retrieve()
                .bodyToMono(Map.class)
                .flatMap(r -> requireOk("set-password", username, r))
                .then();
    }

    /** Property an admin-created account carries until its owner picks their own password. */
    public static final String MUST_CHANGE_PROPERTY = "must_change_password";

    /** True when Casdoor holds the first-login flag for {@code username}. Dark or unreadable means false (never locks anyone out). */
    @SuppressWarnings("unchecked")
    public Mono<Boolean> mustChangePassword(String username) {
        if (http == null) {
            return Mono.just(false);
        }
        return http.get()
                .uri(uri -> uri.path("/api/get-user").queryParam("id", organization + "/" + username).build())
                .retrieve().bodyToMono(Map.class)
                .map(r -> r.get("data") instanceof Map<?, ?> u && (Boolean.TRUE.equals(u.get("needUpdatePassword"))
                        || u.get("properties") instanceof Map<?, ?> props
                        && props.get(MUST_CHANGE_PROPERTY) != null && !"".equals(props.get(MUST_CHANGE_PROPERTY))))
                .onErrorReturn(false);
    }

    /** Remove the first-login flag: read the user, drop the one property, write only the properties column back. */
    @SuppressWarnings("unchecked")
    public Mono<Void> clearMustChangePassword(String username) {
        if (http == null) {
            return Mono.empty();
        }
        return http.get()
                .uri(uri -> uri.path("/api/get-user").queryParam("id", organization + "/" + username).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(r -> dropMustChangeProperty(username, r));
    }

    /** Write back {@code username}'s properties without the first-login flag; nothing when it is not set. */
    @SuppressWarnings("unchecked")
    private Mono<Void> dropMustChangeProperty(String username, Map<?, ?> r) {
        if (!(r.get("data") instanceof Map<?, ?> u)) {
            return Mono.empty();
        }
        boolean hasProp = u.get("properties") instanceof Map<?, ?> p && p.get(MUST_CHANGE_PROPERTY) != null;
        boolean hasNative = Boolean.TRUE.equals(u.get("needUpdatePassword"));
        if (!hasProp && !hasNative) {
            return Mono.empty();
        }
        // A user can write their OWN properties in Casdoor (generator#848 / games#59), so the
        // authoritative flag is Casdoor's needUpdatePassword, which the server will not let a user
        // clear. Both are cleared here, by this service's own admin credential.
        Map<String, Object> kept = u.get("properties") instanceof Map<?, ?> p
                ? new LinkedHashMap<>((Map<String, Object>) p) : new LinkedHashMap<>();
        kept.remove(MUST_CHANGE_PROPERTY);
        Map<String, Object> body = new LinkedHashMap<>((Map<String, Object>) u);
        body.put("properties", kept);
        body.put("needUpdatePassword", false);
        return http.post()
                .uri(uri -> uri.path("/api/update-user").queryParam("id", organization + "/" + username)
                        .queryParam("columns", "properties,need_update_password").build())
                .bodyValue(body).retrieve().bodyToMono(Map.class)
                .flatMap(w -> requireOk("update-user", username, w))
                .then();
    }

    /**
     * Change the caller's OWN Casdoor email. {@code username} MUST be the caller's
     * Casdoor username derived from the JWT's {@code preferred_username} claim (see
     * {@link #changePassword}). The production path sends a verification code
     * first; here the live-confirmed update-user shape is issued:
     * {@code columns=email} scopes the write to the email column ONLY, which is
     * what makes the partial {@code {owner,name,email}} body valid (without it
     * Casdoor full-object-validates and rejects — live-verified) and guarantees
     * no other user field is touched.
     */
    public Mono<Void> changeEmail(String username, String newEmail) {
        if (http == null) {
            log.info("[casdoor-user] (stub) email change for {}/{} -> {} — wired but Casdoor write disabled "
                    + "(casdoor.account.enabled=false)", organization, username, newEmail);
            return Mono.empty();
        }
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("owner", organization);
        user.put("name", username);
        user.put("email", newEmail);
        return http.post()
                .uri(uri -> uri.path("/api/update-user")
                        .queryParam("id", organization + "/" + username)
                        .queryParam("columns", "email").build())
                .bodyValue(user)
                .retrieve()
                .bodyToMono(Map.class)
                .flatMap(r -> requireOk("update-user(email)", username, r))
                .then();
    }

    /**
     * Set the caller's Casdoor {@code avatar} (the OIDC {@code picture} claim every SSO consumer
     * reads: the forum, Matrix SSO clients, Akkoma). {@code columns=avatar} scopes the write to
     * that one column, like {@link #changeEmail}. Stub-gated the same way.
     */
    public Mono<Void> setAvatar(String username, String avatarUrl) {
        if (http == null) {
            log.info("[casdoor-user] (stub) avatar for {}/{} -> {} - Casdoor write disabled "
                    + "(casdoor.account.enabled=false)", organization, username, avatarUrl);
            return Mono.empty();
        }
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("owner", organization);
        user.put("name", username);
        user.put("avatar", avatarUrl);
        return http.post()
                .uri(uri -> uri.path("/api/update-user")
                        .queryParam("id", organization + "/" + username)
                        .queryParam("columns", "avatar").build())
                .bodyValue(user)
                .retrieve()
                .bodyToMono(Map.class)
                .flatMap(r -> requireOk("update-user(avatar)", username, r))
                .then();
    }

    /**
     * Create an INVITED person's Casdoor account, already linked to their Google or Discord id
     * (hugmesh-generator#1107): {@code POST /api/add-user} with {@code linkField} (Casdoor's
     * {@code google} / {@code discord} user field) set to the provider's immutable id, so
     * Casdoor's own provider sign-in finds this account by that id and by nothing else (the
     * Casdoor providers carry {@code bindingRule: []}, so no email or name match can link a
     * stranger). The caller has already checked the invite and the verified email; this is
     * only the write.
     *
     * <p>FAIL-CLOSED when dark: unlike the profile writes above (whose stub is a logged no-op),
     * a stubbed account creation would let the sign-up leg believe an account exists that
     * does not, so with {@code casdoor.account.enabled=false} this errors.
     */
    public Mono<Void> addLinkedUser(String username, String displayName, String email,
                                    String linkField, String providerId) {
        if (http == null) {
            return Mono.error(new IllegalStateException(
                    "Casdoor account writes disabled (casdoor.account.enabled=false)"));
        }
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("owner", organization);
        user.put("name", username);
        user.put("displayName", displayName == null || displayName.isBlank() ? username : displayName);
        user.put("type", "normal-user");
        if (email != null && !email.isBlank()) {
            user.put("email", email);
            user.put("emailVerified", true);
        }
        user.put(linkField, providerId);
        // An account made from a provider sign-in has no password the person chose: Casdoor's own flag holds every
        // other call (PasswordChangeRequiredFilter) until they set one, so password sign-in always exists.
        user.put("needUpdatePassword", true);
        return http.post()
                .uri("/api/add-user")
                .header(org.springframework.http.HttpHeaders.ACCEPT_LANGUAGE, CASDOOR_LANGUAGE)
                .bodyValue(user)
                .retrieve()
                .bodyToMono(Map.class)
                .flatMap(r -> requireOk("add-user", username, r, true))
                .then();
    }

    /**
     * What Casdoor holds for {@code username} in {@code linkField}: empty when there is no such
     * account, {@code Optional.of("")} for an account with no link, else the linked provider
     * id. Fail-closed when dark (errors), like {@link #addLinkedUser}.
     */
    public Mono<java.util.Optional<String>> linkOf(String username, String linkField) {
        if (http == null) {
            return Mono.error(new IllegalStateException(
                    "Casdoor account reads disabled (casdoor.account.enabled=false)"));
        }
        return http.get()
                .uri(uri -> uri.path("/api/get-user").queryParam("id", organization + "/" + username).build())
                .retrieve()
                .bodyToMono(Map.class)
                .map(r -> {
                    Object data = r == null ? null : r.get("data");
                    if (!(data instanceof Map<?, ?> user) || user.isEmpty()) {
                        return java.util.Optional.<String>empty();
                    }
                    Object v = user.get(linkField);
                    return java.util.Optional.of(v == null ? "" : v.toString());
                });
    }

    /**
     * The ways {@code username} can sign in, from ONE {@code get-user} read: whether a password is set, and what each
     * of {@code linkFields} holds. Casdoor masks a set password as {@code "***"} and leaves an unset one empty, so the
     * password itself is never seen here. An unknown account is an empty state (no password, nothing linked). Dark is
     * an error, like {@link #linkOf}: a caller that would remove a way in must not guess.
     */
    public Mono<SignInState> signInState(String username, java.util.Collection<String> linkFields) {
        if (http == null) {
            return Mono.error(new IllegalStateException(
                    "Casdoor account reads disabled (casdoor.account.enabled=false)"));
        }
        return http.get()
                .uri(uri -> uri.path("/api/get-user").queryParam("id", organization + "/" + username).build())
                .retrieve()
                .bodyToMono(Map.class)
                .map(r -> signInStateOf(r, linkFields));
    }

    private static SignInState signInStateOf(Map<?, ?> r, java.util.Collection<String> linkFields) {
        Object data = r == null ? null : r.get("data");
        Map<String, String> links = new LinkedHashMap<>();
        if (!(data instanceof Map<?, ?> user) || user.isEmpty()) {
            return new SignInState(false, links);
        }
        for (String f : linkFields) {
            Object v = user.get(f);
            links.put(f, v == null ? "" : v.toString());
        }
        Object pw = user.get("password");
        return new SignInState(pw != null && !pw.toString().isEmpty(), links);
    }

    /** What {@link #signInState} read: a password is set, and each link field's value ("" when not linked). */
    public record SignInState(boolean passwordSet, Map<String, String> links) {
        public SignInState {
            links = links == null ? Map.of() : Map.copyOf(links);
        }

        @Override
        public Map<String, String> links() {
            return Map.copyOf(links);
        }

        public boolean linked(String linkField) {
            String v = links.get(linkField);
            return v != null && !v.isBlank();
        }
    }

    /**
     * Link an EXISTING account to a provider id: {@code update-user} with
     * {@code columns=<linkField>}, so no other field is touched (the {@link #changeEmail}
     * pattern). Only ever called for the account an invite NAMES (provisioning wrote that
     * invite for that user), never for a name derived from the provider's profile.
     */
    public Mono<Void> linkExistingUser(String username, String linkField, String providerId) {
        if (http == null) {
            return Mono.error(new IllegalStateException(
                    "Casdoor account writes disabled (casdoor.account.enabled=false)"));
        }
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("owner", organization);
        user.put("name", username);
        user.put(linkField, providerId);
        return http.post()
                .uri(uri -> uri.path("/api/update-user")
                        .queryParam("id", organization + "/" + username)
                        .queryParam("columns", linkField).build())
                .bodyValue(user)
                .retrieve()
                .bodyToMono(Map.class)
                .flatMap(r -> requireOk("update-user(" + linkField + ")", username, r))
                .then();
    }

    /** Remove a provider link (the user's field emptied; no other field touched). */
    public Mono<Void> unlinkUser(String username, String linkField) {
        return linkExistingUser(username, linkField, "");
    }

    /**
     * The username whose {@code linkField} holds {@code providerId}, if any (a provider identity belongs to ONE
     * account). Fail-closed: an error or an unreadable answer is an error, never "nobody", so a link is refused
     * rather than risked.
     */
    @SuppressWarnings("unchecked")
    public Mono<java.util.Optional<String>> usernameLinkedTo(String linkField, String providerId) {
        if (http == null) {
            return Mono.error(new IllegalStateException("Casdoor account reads disabled (casdoor.account.enabled=false)"));
        }
        return http.get()
                .uri(uri -> uri.path("/api/get-users").queryParam("owner", organization)
                        .queryParam("field", linkField).queryParam("value", providerId).build())
                .retrieve().bodyToMono(Map.class)
                .map(r -> ownerOf(r, linkField, providerId));
    }

    /** Accounts read per call (about 5 KB each; the client takes 256 KB), and the most calls. */
    static final int LINK_PAGE = 20;
    private static final int LINK_PAGES = 500;

    /** Every account with a link of this kind: the provider's id to the username. An error is an error, never "none". */
    public Mono<Map<String, String>> linksOf(String linkField) {
        if (http == null) {
            return Mono.error(new IllegalStateException("Casdoor account reads disabled (casdoor.account.enabled=false)"));
        }
        return linkPage(1).expand(p -> p.last() || p.number() >= LINK_PAGES ? Mono.empty() : linkPage(p.number() + 1))
                .collect(LinkedHashMap::new, (out, page) -> {
                    for (Object o : page.users()) {
                        if (o instanceof Map<?, ?> u && u.get(linkField) != null && !u.get(linkField).toString().isBlank()) {
                            out.put(u.get(linkField).toString(), String.valueOf(u.get("name")));
                        }
                    }
                });
    }

    private record LinkPage(int number, java.util.List<?> users, boolean last) { }

    private Mono<LinkPage> linkPage(int number) {
        return http.get().uri(uri -> uri.path("/api/get-users").queryParam("owner", organization)
                        .queryParam("p", number).queryParam("pageSize", LINK_PAGE).build())
                .retrieve().bodyToMono(Map.class).map(r -> {
                    if (!(r.get("data") instanceof java.util.List<?> users)) {
                        throw new IllegalStateException("get-users answered without a user list");
                    }
                    // `data2` is the total. Past the end Casdoor repeats its last page, so its size alone cannot end this.
                    boolean more = users.size() == LINK_PAGE
                            && r.get("data2") instanceof Number total && total.longValue() > (long) number * LINK_PAGE;
                    return new LinkPage(number, users, !more);
                });
    }

    private static java.util.Optional<String> ownerOf(Map<?, ?> r, String linkField, String providerId) {
        Object data = r == null ? null : r.get("data");
        if (!(data instanceof java.util.List<?> users)) {
            throw new IllegalStateException("get-users answered without a user list");
        }
        for (Object o : users) {
            if (o instanceof Map<?, ?> u && providerId.equals(String.valueOf(u.get(linkField)))) {
                return java.util.Optional.of(String.valueOf(u.get("name")));
            }
        }
        return java.util.Optional.empty();
    }

    /** First password of an account made from a provider sign-in: no old password exists to ask for. */
    public Mono<Void> setInitialPassword(String username, String newPassword) {
        return changePassword(username, "", newPassword);
    }

    /** Casdoor's set-password expects form-encoding (live-verified); build the urlencoded body. */
    private static MultiValueMap<String, String> form(Map<String, String> fields) {
        LinkedMultiValueMap<String, String> mv = new LinkedMultiValueMap<>();
        fields.forEach(mv::add);
        return mv;
    }

    /**
     * Casdoor's REST surface answers HTTP 200 for REFUSED operations too, carrying
     * {@code {"status":"error","msg":...}} in the body — so the HTTP status alone is
     * meaningless and the body's {@code status} field is the real outcome. A non-ok
     * body becomes a 400 {@link ApiException} carrying Casdoor's own message (wrong
     * old password, unknown user, org policy), which the exception handler surfaces
     * to the caller. NEVER log-and-complete: that is exactly the "change password
     * reports success but nothing changed" defect this method exists to prevent.
     */
    private static Mono<Map<?, ?>> requireOk(String op, String subject, Map<?, ?> response) {
        return requireOk(op, subject, response, false);
    }

    /**
     * {@link #requireOk(String, String, Map)}; with {@code classifyExists} a refusal that says the
     * user already exists becomes the typed {@link AlreadyExistsException}. Casdoor gives a
     * refusal only as {@code msg} text, so this is the one place its wording is read for that.
     */
    private static Mono<Map<?, ?>> requireOk(String op, String subject, Map<?, ?> response,
                                             boolean classifyExists) {
        if (response != null && "ok".equals(response.get("status"))) {
            return Mono.just(response);
        }
        Object msg = response == null ? null : response.get("msg");
        String detail = (msg == null || String.valueOf(msg).isBlank())
                ? "no error message from the IdP" : String.valueOf(msg);
        log.warn("[casdoor-user] {} for {} REFUSED by Casdoor: {}", op, subject, detail);
        if (classifyExists && isAlreadyExists(detail)) {
            return Mono.error(new AlreadyExistsException(
                    "identity provider refused " + op + ": " + detail));
        }
        return Mono.error(ApiException.badRequest("identity provider refused " + op + ": " + detail));
    }

    /**
     * Casdoor 3.80.0's English add-user refusal for a taken name or email: "The user: %s already
     * exists" ({@code controllers/user.go}). Pinned by CasdoorUserClientTest; a reworded message
     * degrades to a generic failure, never to a created account.
     */
    static final String ALREADY_EXISTS = "already exists";

    static boolean isAlreadyExists(String detail) {
        return detail != null && detail.toLowerCase(java.util.Locale.ROOT).contains(ALREADY_EXISTS);
    }

    /** The language the add-user call asks Casdoor to answer in, so {@link #isAlreadyExists} matches. */
    static final String CASDOOR_LANGUAGE = "en";

    /** Casdoor refused to create a user because that name (or email) is already taken. */
    public static final class AlreadyExistsException extends RuntimeException {
        public AlreadyExistsException(String message) {
            super(message);
        }
    }
}

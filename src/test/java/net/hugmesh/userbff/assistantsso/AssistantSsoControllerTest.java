package net.hugmesh.userbff.assistantsso;

import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.CanonicalIdentityResolver;
import net.hugmesh.userbff.config.SecurityConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.BodyInserters;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * The provider hands the assistant app a code only to a person signed in on the site, only to the configured
 * callback, and the app can redeem it only with the client secret and the PKCE verifier.
 */
@WebFluxTest(controllers = AssistantSsoController.class)
@Import({SecurityConfig.class, CanonicalIdentityResolver.class, AssistantSsoTokens.class})
@TestPropertySource(properties = {
        "app.assistant-sso.enabled=true",
        "app.assistant-sso.client-id=app-open-webui",
        "app.assistant-sso.client-secret=s3cret-value",
        "app.assistant-sso.signing-key=0123456789abcdef0123456789abcdef-test",
        "app.assistant-sso.redirect-uri=https://chat.example/oauth/oidc/callback",
        "app.assistant-sso.public-url=https://site.example/",
        "app.assistant-sso.internal-url=http://bff.internal:8080"})
class AssistantSsoControllerTest {

    static final String CB = "https://chat.example/oauth/oidc/callback";
    static final String VERIFIER = "v".repeat(50);

    @Autowired ApplicationContext context;
    @Autowired AssistantSsoTokens tokens;
    WebTestClient client;

    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean AdminBffInternalClient adminBff;

    @BeforeEach
    void setUp() {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    static Collection<GrantedAuthority> roles(String... r) {
        List<GrantedAuthority> l = new ArrayList<>();
        for (String s : r) { l.add(new SimpleGrantedAuthority(s)); }
        return l;
    }

    static String challenge() throws Exception {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
    }

    static AssistantSsoTokens.Identity alice() {
        return new AssistantSsoTokens.Identity("sub-alice", "alice", "alice@example.org", "Alice", "user");
    }

    WebTestClient.RequestHeadersSpec<?> authorize(WebTestClient c, String redirect) throws Exception {
        String ch = challenge();
        return c.get().uri(b -> b.path("/bff/user/assistant-sso/authorize")
                .queryParam("client_id", "app-open-webui").queryParam("redirect_uri", redirect)
                .queryParam("response_type", "code").queryParam("state", "st8")
                .queryParam("code_challenge", ch).queryParam("code_challenge_method", "S256").build());
    }

    WebTestClient as(String... roles) {
        return client.mutateWith(mockJwt().jwt(j -> j.subject("sub-alice").claim("preferred_username", "alice")
                .claim("email", "alice@example.org").claim("name", "Alice")).authorities(roles(roles)));
    }

    String codeFrom(WebTestClient c) throws Exception {
        String loc = authorize(c, CB).exchange().expectStatus().isFound().returnResult(String.class)
                .getResponseHeaders().getFirst("Location");
        assertThat(loc).startsWith(CB + "?code=asc_").contains("&state=st8");
        return loc.substring(loc.indexOf("code=") + 5, loc.indexOf("&state"));
    }

    @Test
    void aSignedInMember_getsACodeOnTheConfiguredCallback_carryingWhoTheyAre() throws Exception {
        var who = tokens.redeemCode(codeFrom(as("ROLE_USER"))).get().identity();
        assertThat(who.subject()).isEqualTo("sub-alice");
        assertThat(who.email()).isEqualTo("alice@example.org");
        assertThat(who.name()).isEqualTo("Alice");
        assertThat(who.role()).isEqualTo("user");
    }

    @Test
    void onlyAdminsAreMappedToTheAppsAdminRole() throws Exception {
        assertThat(tokens.redeemCode(codeFrom(as("ROLE_USER", "ROLE_MOD"))).get().identity().role()).isEqualTo("user");
        assertThat(tokens.redeemCode(codeFrom(as("ROLE_USER", "ROLE_ADMIN"))).get().identity().role()).isEqualTo("admin");
        assertThat(tokens.redeemCode(codeFrom(as("ROLE_USER", "ROLE_SUPERADMIN"))).get().identity().role()).isEqualTo("admin");
    }

    @Test
    void aPersonWithoutAnEmailGetsAnInertAddress() throws Exception {
        var bare = client.mutateWith(mockJwt().jwt(j -> j.subject("sub-bob").claim("preferred_username", "bob smith"))
                .authorities(roles("ROLE_USER")));
        assertThat(tokens.redeemCode(codeFrom(bare)).get().identity().email()).isEqualTo("bob_smith@members.invalid");
    }

    @Test
    void notSignedIn_isAReadablePage_notARedirect() throws Exception {
        authorize(client, CB).exchange().expectStatus().isUnauthorized()
                .expectHeader().contentTypeCompatibleWith("text/html");
    }

    @Test
    void aRedirectWeDidNotConfigure_isNeverFollowed() throws Exception {
        authorize(as("ROLE_USER"), "https://evil.example/cb").exchange().expectStatus().isBadRequest();
    }

    @Test
    void theTokenEndpoint_needsTheSecret_thePkceVerifier_andTheSameRedirect() throws Exception {
        form(tokens.issueCode(alice(), challenge(), CB), "wrong", VERIFIER, CB).exchange().expectStatus().isUnauthorized();
        form(tokens.issueCode(alice(), challenge(), CB), "s3cret-value", "x".repeat(50), CB).exchange().expectStatus().isBadRequest();
        form(tokens.issueCode(alice(), challenge(), CB), "s3cret-value", VERIFIER, "https://evil.example/cb")
                .exchange().expectStatus().isBadRequest();
        String code = tokens.issueCode(alice(), challenge(), CB);
        form(code, "s3cret-value", VERIFIER, CB).exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.token_type").isEqualTo("Bearer").jsonPath("$.access_token").exists();
        form(code, "s3cret-value", VERIFIER, CB).exchange().expectStatus().isBadRequest();
    }

    @Test
    void discovery_namesThePublicAuthorizeUrl_andTheInternalTokenAndUserinfoUrls() {
        client.get().uri("/bff/user/assistant-sso/openid-configuration").exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.issuer").isEqualTo("https://site.example")
                .jsonPath("$.authorization_endpoint").isEqualTo("https://site.example/oauth/assistant/authorize")
                .jsonPath("$.token_endpoint").isEqualTo("http://bff.internal:8080/bff/user/assistant-sso/token")
                .jsonPath("$.userinfo_endpoint").isEqualTo("http://bff.internal:8080/bff/user/assistant-sso/userinfo");
    }

    @Test
    void userinfo_answersTheClaims_forAValidAccessToken_andNothingElse() {
        String at = tokens.issueAccessToken(alice());
        client.get().uri("/bff/user/assistant-sso/userinfo").header("Authorization", "Bearer " + at).exchange()
                .expectStatus().isOk().expectBody()
                .jsonPath("$.sub").isEqualTo("sub-alice").jsonPath("$.email").isEqualTo("alice@example.org")
                .jsonPath("$.name").isEqualTo("Alice").jsonPath("$.roles[0]").isEqualTo("user");
        client.get().uri("/bff/user/assistant-sso/userinfo").header("Authorization", "Bearer assso_forged.x.y").exchange()
                .expectStatus().isUnauthorized();
        client.get().uri("/bff/user/assistant-sso/userinfo").exchange().expectStatus().isUnauthorized();
    }

    @Test
    void aMatrixTokenIsNotAnAssistantToken() {
        client.get().uri("/bff/user/assistant-sso/userinfo").header("Authorization", "Bearer mxsso_abc.def").exchange()
                .expectStatus().isUnauthorized();
    }

    private WebTestClient.RequestHeadersSpec<?> form(String code, String secret, String verifier, String redirect) {
        return client.post().uri("/bff/user/assistant-sso/token")
                .contentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("grant_type", "authorization_code").with("code", code)
                        .with("client_id", "app-open-webui").with("client_secret", secret)
                        .with("code_verifier", verifier).with("redirect_uri", redirect));
    }
}

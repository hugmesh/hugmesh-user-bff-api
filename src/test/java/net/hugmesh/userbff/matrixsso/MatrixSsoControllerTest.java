package net.hugmesh.userbff.matrixsso;

import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.CanonicalIdentityResolver;
import net.hugmesh.userbff.config.SecurityConfig;
import net.hugmesh.userbff.hsproxy.MintedToken;
import net.hugmesh.userbff.hsproxy.ServiceTokenBroker;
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
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * The provider is the ONE place the right to connect an own Matrix app is enforced: a code goes only to a signed-in
 * person holding the right, only to the configured redirect, and the homeserver can redeem it only with the client
 * secret and the PKCE verifier.
 */
@WebFluxTest(controllers = MatrixSsoController.class)
@Import({SecurityConfig.class, CanonicalIdentityResolver.class, MatrixSsoTokens.class})
@TestPropertySource(properties = {
        "app.matrix-sso.enabled=true",
        "app.matrix-sso.client-id=app-tuwunel",
        "app.matrix-sso.client-secret=s3cret-value",
        "app.matrix-sso.signing-key=0123456789abcdef0123456789abcdef-test",
        "app.matrix-sso.public-url=https://site.example/",
        "app.matrix-sso.internal-url=http://bff.internal:8080"})
class MatrixSsoControllerTest {

    static final String CB = "https://site.example/_matrix/client/unstable/login/sso/callback/app-tuwunel";
    static final String VERIFIER = "v".repeat(50);

    @Autowired ApplicationContext context;
    @Autowired MatrixSsoTokens tokens;
    WebTestClient client;

    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean AdminBffInternalClient adminBff;
    @MockitoBean ServiceTokenBroker broker;

    @BeforeEach
    void setUp() throws Exception {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
        when(broker.mintMatrix(anyString(), anyString())).thenReturn(Mono.just(
                new MintedToken("t", null, Instant.now().plusSeconds(60), "alice")));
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

    WebTestClient.RequestHeadersSpec<?> authorize(WebTestClient c, String redirect) throws Exception {
        String ch = challenge();
        return c.get().uri(b -> b.path("/bff/user/matrix-sso/authorize")
                .queryParam("client_id", "app-tuwunel").queryParam("redirect_uri", redirect)
                .queryParam("response_type", "code").queryParam("state", "st8")
                .queryParam("code_challenge", ch).queryParam("code_challenge_method", "S256").build());
    }

    /** Seeing the page grants nothing; this follows it the way a browser does: GET the Allow page, press Allow. */
    org.springframework.test.web.reactive.server.WebTestClient.ResponseSpec allow(WebTestClient c) throws Exception {
        String page = new String(authorize(c, CB).exchange().expectStatus().isOk()
                .expectHeader().contentTypeCompatibleWith("text/html")
                .expectHeader().value("Content-Security-Policy", v -> assertThat(v).contains("nonce-"))
                .expectBody().returnResult().getResponseBody(), StandardCharsets.UTF_8);
        assertThat(page).contains("Allow your Matrix app").contains(">Allow<").contains(">Cancel<");
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("name=\"consent\" value=\"([^\"]+)\"").matcher(page);
        assertThat(m.find()).isTrue();
        return c.post().uri("/bff/user/matrix-sso/authorize")
                .contentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED)
                .bodyValue("state=st8&code_challenge=" + challenge() + "&consent=" + m.group(1) + "&decision=allow")
                .exchange();
    }

    WebTestClient as(String... roles) {
        return client.mutateWith(mockJwt().jwt(j -> j.subject("sub-alice").claim("localpart", "alice"))
                .authorities(roles(roles)));
    }

    @Test
    void aGrantedPerson_getsACodeOnTheConfiguredRedirect_andTheAccountIsEnsured() throws Exception {
        verify(broker, never()).mintMatrix(anyString(), anyString());   // seeing the page mints nothing
        var res = allow(as("ROLE_USER", "ROLE_MATRIX_EXTERNAL_CLIENT")).expectStatus().isFound()
                .returnResult(String.class);
        String loc = res.getResponseHeaders().getFirst("Location");
        assertThat(loc).startsWith(CB + "?code=mxc_").contains("&state=st8");
        verify(broker).mintMatrix("sub-alice", "alice");
        String code = loc.substring(loc.indexOf("code=") + 5, loc.indexOf("&state"));
        assertThat(tokens.redeemCode(code).get().localpart()).isEqualTo("alice");
    }

    @Test
    void aMemberWithoutTheRight_isRefused_andNothingIsMinted() throws Exception {
        authorize(as("ROLE_USER"), CB).exchange().expectStatus().isForbidden()
                .expectHeader().contentTypeCompatibleWith("text/html");
        verify(broker, never()).mintMatrix(anyString(), anyString());
    }

    @Test
    void moderatorsAndAdmins_holdTheRight() throws Exception {
        allow(as("ROLE_USER", "ROLE_MOD")).expectStatus().isFound();
        allow(as("ROLE_USER", "ROLE_ADMIN")).expectStatus().isFound();
        allow(as("ROLE_USER", "ROLE_SUPERADMIN")).expectStatus().isFound();
    }

    @Test
    void notSignedIn_isAReadablePage_notARedirect() throws Exception {
        authorize(client, CB).exchange().expectStatus().isUnauthorized()
                .expectHeader().contentTypeCompatibleWith("text/html")
                .expectBody(String.class).value(b -> assertThat(b).contains("Sign in").contains("/bff/login"));
    }

    @Test
    void cancel_sendsAccessDeniedBack_andMintsNothing() throws Exception {
        as("ROLE_USER", "ROLE_MATRIX_EXTERNAL_CLIENT").post().uri("/bff/user/matrix-sso/authorize")
                .contentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED)
                .bodyValue("state=st8&code_challenge=" + challenge() + "&decision=deny")
                .exchange().expectStatus().isFound()
                .expectHeader().value("Location", v -> assertThat(v).startsWith(CB + "?error=access_denied&state=st8"));
        verify(broker, never()).mintMatrix(anyString(), anyString());
    }

    @Test
    void allow_withoutTheConsentTokenTheAllowPageIssued_isRefused() throws Exception {
        as("ROLE_USER", "ROLE_MATRIX_EXTERNAL_CLIENT").post().uri("/bff/user/matrix-sso/authorize")
                .contentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED)
                .bodyValue("state=st8&code_challenge=" + challenge() + "&consent=forged&decision=allow")
                .exchange().expectStatus().isBadRequest();
        verify(broker, never()).mintMatrix(anyString(), anyString());
    }

    @Test
    void aRedirectWeDidNotConfigure_isNeverFollowed() throws Exception {
        authorize(as("ROLE_USER", "ROLE_MATRIX_EXTERNAL_CLIENT"), "https://evil.example/cb")
                .exchange().expectStatus().isBadRequest();
        verify(broker, never()).mintMatrix(anyString(), anyString());
    }

    @Test
    void theTokenEndpoint_needsTheSecret_thePkceVerifier_andTheSameRedirect() throws Exception {
        String code = tokens.issueCode("alice", challenge(), CB);
        form(code, "wrong", VERIFIER, CB).exchange().expectStatus().isUnauthorized();
        String c2 = tokens.issueCode("alice", challenge(), CB);
        form(c2, "s3cret-value", "x".repeat(50), CB).exchange().expectStatus().isBadRequest();
        String c3 = tokens.issueCode("alice", challenge(), CB);
        form(c3, "s3cret-value", VERIFIER, "https://evil.example/cb").exchange().expectStatus().isBadRequest();
        String c4 = tokens.issueCode("alice", challenge(), CB);
        form(c4, "s3cret-value", VERIFIER, CB).exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.token_type").isEqualTo("Bearer").jsonPath("$.access_token").exists();
        form(c4, "s3cret-value", VERIFIER, CB).exchange().expectStatus().isBadRequest();
    }

    @Test
    void discovery_namesThePublicAuthorizeUrl_andTheInternalTokenAndUserinfoUrls() {
        client.get().uri("/bff/user/matrix-sso/openid-configuration").exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.issuer").isEqualTo("https://site.example")
                .jsonPath("$.authorization_endpoint").isEqualTo("https://site.example/oauth/matrix/authorize")
                .jsonPath("$.token_endpoint").isEqualTo("http://bff.internal:8080/bff/user/matrix-sso/token")
                .jsonPath("$.userinfo_endpoint").isEqualTo("http://bff.internal:8080/bff/user/matrix-sso/userinfo");
    }

    @Test
    void userinfo_answersTheLocalpart_forAValidAccessToken_andNothingElse() throws Exception {
        String at = tokens.issueAccessToken("alice");
        client.get().uri("/bff/user/matrix-sso/userinfo").header("Authorization", "Bearer " + at).exchange()
                .expectStatus().isOk().expectBody().jsonPath("$.preferred_username").isEqualTo("alice");
        client.get().uri("/bff/user/matrix-sso/userinfo").header("Authorization", "Bearer mxsso_forged.x.y").exchange()
                .expectStatus().isUnauthorized();
        client.get().uri("/bff/user/matrix-sso/userinfo").exchange().expectStatus().isUnauthorized();
    }

    private WebTestClient.RequestHeadersSpec<?> form(String code, String secret, String verifier, String redirect) {
        return client.post().uri("/bff/user/matrix-sso/token")
                .contentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData("grant_type", "authorization_code").with("code", code)
                        .with("client_id", "app-tuwunel").with("client_secret", secret)
                        .with("code_verifier", verifier).with("redirect_uri", redirect));
    }
}

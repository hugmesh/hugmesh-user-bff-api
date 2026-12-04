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

/** With the role requirement switched on, only holders of the assistant role (and administrators) get a code. */
@WebFluxTest(controllers = AssistantSsoController.class)
@Import({SecurityConfig.class, CanonicalIdentityResolver.class, AssistantSsoTokens.class})
@TestPropertySource(properties = {
        "app.assistant-sso.enabled=true",
        "app.assistant-sso.require-role=true",
        "app.assistant-sso.client-id=app-open-webui",
        "app.assistant-sso.client-secret=s3cret-value",
        "app.assistant-sso.signing-key=0123456789abcdef0123456789abcdef-test",
        "app.assistant-sso.redirect-uri=https://chat.example/oauth/oidc/callback",
        "app.assistant-sso.public-url=https://site.example/",
        "app.assistant-sso.internal-url=http://bff.internal:8080"})
class AssistantSsoRoleGateTest {

    static final String CB = "https://chat.example/oauth/oidc/callback";
    static final String VERIFIER = "v".repeat(50);

    @Autowired ApplicationContext context;
    WebTestClient client;

    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean AdminBffInternalClient adminBff;

    @BeforeEach
    void setUp() {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    WebTestClient.ResponseSpec authorizeAs(String... roles) throws Exception {
        String ch = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
        List<GrantedAuthority> auth = new ArrayList<>();
        for (String r : roles) { auth.add(new SimpleGrantedAuthority(r)); }
        return client.mutateWith(mockJwt().jwt(j -> j.subject("sub-alice").claim("preferred_username", "alice")).authorities(auth))
                .get().uri(b -> b.path("/bff/user/assistant-sso/authorize")
                        .queryParam("client_id", "app-open-webui").queryParam("redirect_uri", CB)
                        .queryParam("response_type", "code").queryParam("state", "st8")
                        .queryParam("code_challenge", ch).queryParam("code_challenge_method", "S256").build())
                .exchange();
    }

    @Test
    void aPlainMemberIsToldToAskForTheAssistantRole() throws Exception {
        authorizeAs("ROLE_USER").expectStatus().isForbidden().expectBody(String.class)
                .value(b -> assertThat(b).contains("assistant role"));
    }

    @Test
    void aModeratorWithoutTheRoleIsAlsoRefused() throws Exception {
        authorizeAs("ROLE_USER", "ROLE_MOD").expectStatus().isForbidden();
    }

    @Test
    void theAssistantRoleHolderGetsACode() throws Exception {
        authorizeAs("ROLE_USER", "ROLE_ASSISTANT").expectStatus().isFound();
    }

    @Test
    void administratorsAlwaysGetACode() throws Exception {
        authorizeAs("ROLE_USER", "ROLE_ADMIN").expectStatus().isFound();
        authorizeAs("ROLE_USER", "ROLE_SUPERADMIN").expectStatus().isFound();
    }
}

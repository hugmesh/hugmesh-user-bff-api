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
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;

import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/** With nothing configured the provider is dark: every endpoint answers 503 and issues nothing. */
@WebFluxTest(controllers = AssistantSsoController.class)
@Import({SecurityConfig.class, CanonicalIdentityResolver.class, AssistantSsoTokens.class})
class AssistantSsoDarkTest {

    @Autowired ApplicationContext context;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean AdminBffInternalClient adminBff;
    WebTestClient client;

    @BeforeEach
    void setUp() {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    @Test
    void everyEndpointAnswers503() {
        client.get().uri("/bff/user/assistant-sso/openid-configuration").exchange().expectStatus().isEqualTo(503);
        client.get().uri("/bff/user/assistant-sso/userinfo").exchange().expectStatus().isEqualTo(503);
        client.get().uri("/bff/user/assistant-sso/authorize").exchange().expectStatus().isEqualTo(503);
    }
}

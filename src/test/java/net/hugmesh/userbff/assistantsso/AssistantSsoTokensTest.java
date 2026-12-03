package net.hugmesh.userbff.assistantsso;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class AssistantSsoTokensTest {

    static final String KEY = "0123456789abcdef0123456789abcdef-test";
    static final AssistantSsoTokens.Identity WHO =
            new AssistantSsoTokens.Identity("sub-1", "alice", "a@example.org", "Alice A.", "admin");

    @Test
    void aCodeRoundTrips_andIsSingleUse() {
        var t = new AssistantSsoTokens(KEY);
        String code = t.issueCode(WHO, "chal", "https://chat.example/cb");
        var claims = t.redeemCode(code).orElseThrow();
        assertThat(claims.identity()).isEqualTo(WHO);
        assertThat(claims.challenge()).isEqualTo("chal");
        assertThat(claims.redirectUri()).isEqualTo("https://chat.example/cb");
        assertThat(t.redeemCode(code)).isEmpty();
    }

    @Test
    void fieldsWithDotsAndEmptyValuesSurvive() {
        var t = new AssistantSsoTokens(KEY);
        var odd = new AssistantSsoTokens.Identity("s.u.b", "a.b", "", "N.A.M.E", "user");
        assertThat(t.identityOf(t.issueAccessToken(odd))).contains(odd);
    }

    @Test
    void aTamperedOrForeignTokenIsRefused() {
        var t = new AssistantSsoTokens(KEY);
        String at = t.issueAccessToken(WHO);
        assertThat(t.identityOf(at + "x")).isEmpty();
        assertThat(t.identityOf(at.replace("assso_", "mxsso_"))).isEmpty();
        assertThat(new AssistantSsoTokens(KEY + "different").identityOf(at)).isEmpty();
        assertThat(t.redeemCode(at)).isEmpty();
        assertThat(t.identityOf(null)).isEmpty();
    }

    @Test
    void tokensExpire() {
        Instant start = Instant.parse("2026-12-03T00:00:00Z");
        var issuer = new AssistantSsoTokens(KEY, Clock.fixed(start, ZoneOffset.UTC));
        String code = issuer.issueCode(WHO, "c", "r");
        String at = issuer.issueAccessToken(WHO);
        var later = new AssistantSsoTokens(KEY, Clock.fixed(start.plus(Duration.ofSeconds(301)), ZoneOffset.UTC));
        assertThat(later.redeemCode(code)).isEmpty();
        assertThat(later.identityOf(at)).isEmpty();
    }

    @Test
    void aShortKeyIsNotConfigured() {
        assertThat(new AssistantSsoTokens("short").configured()).isFalse();
        assertThat(new AssistantSsoTokens("short").identityOf("assso_x.y")).isEmpty();
    }

    @Test
    void pkceMatchesOnlyTheRightVerifier() throws Exception {
        String verifier = "v".repeat(50);
        String challenge = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                java.security.MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        assertThat(AssistantSsoTokens.pkceMatches(verifier, challenge)).isTrue();
        assertThat(AssistantSsoTokens.pkceMatches("x".repeat(50), challenge)).isFalse();
        assertThat(AssistantSsoTokens.pkceMatches("short", challenge)).isFalse();
    }
}

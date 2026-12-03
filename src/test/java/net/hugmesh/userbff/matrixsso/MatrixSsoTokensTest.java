package net.hugmesh.userbff.matrixsso;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class MatrixSsoTokensTest {

    static final String KEY = "0123456789abcdef0123456789abcdef-test";
    final Instant t0 = Instant.parse("2026-12-02T10:00:00Z");

    MatrixSsoTokens at(Instant now) {
        return new MatrixSsoTokens(KEY, Clock.fixed(now, ZoneOffset.UTC));
    }

    @Test
    void aCode_roundTrips_once() {
        String code = at(t0).issueCode("alice", "chal", "https://x/cb");
        var tokens = at(t0.plusSeconds(5));
        var c = tokens.redeemCode(code);
        assertThat(c).isPresent();
        assertThat(c.get().localpart()).isEqualTo("alice");
        assertThat(c.get().challenge()).isEqualTo("chal");
        assertThat(c.get().redirectUri()).isEqualTo("https://x/cb");
        assertThat(tokens.redeemCode(code)).as("a second use is refused").isEmpty();
    }

    @Test
    void aCode_expires_after_a_minute() {
        String code = at(t0).issueCode("alice", "c", "r");
        assertThat(at(t0.plus(Duration.ofSeconds(61))).redeemCode(code)).isEmpty();
    }

    @Test
    void aForgedOrAlteredToken_isRefused() {
        String code = at(t0).issueCode("alice", "c", "r");
        String other = new MatrixSsoTokens("another-signing-key-another-signing-key", Clock.fixed(t0, ZoneOffset.UTC)).issueCode("alice", "c", "r");
        assertThat(at(t0).redeemCode(other)).as("signed under another key").isEmpty();
        // swap the localpart field, keep the signature
        String[] parts = code.split("\\.");
        parts[2] = Base64.getUrlEncoder().withoutPadding().encodeToString("mallory".getBytes(StandardCharsets.UTF_8));
        assertThat(at(t0).redeemCode(String.join(".", parts))).isEmpty();
        assertThat(at(t0).redeemCode("mxc_garbage")).isEmpty();
        assertThat(at(t0).redeemCode(null)).isEmpty();
    }

    @Test
    void aCodeIsNotAnAccessToken_andTheOtherWayRound() {
        var t = at(t0);
        assertThat(t.localpartOf(t.issueCode("alice", "c", "r"))).isEmpty();
        assertThat(t.redeemCode(t.issueAccessToken("alice"))).isEmpty();
    }

    @Test
    void anAccessToken_carriesTheLocalpart_for_fiveMinutes() {
        String at = at(t0).issueAccessToken("alice");
        assertThat(at(t0.plusSeconds(299)).localpartOf(at)).contains("alice");
        assertThat(at(t0.plusSeconds(301)).localpartOf(at)).isEmpty();
    }

    @Test
    void withoutAKey_nothingIsIssuedOrAccepted() {
        var none = new MatrixSsoTokens("short", Clock.fixed(t0, ZoneOffset.UTC));
        assertThat(none.configured()).isFalse();
        assertThat(none.redeemCode(at(t0).issueCode("a", "c", "r"))).isEmpty();
    }

    @Test
    void pkce_s256() throws Exception {
        String verifier = "a".repeat(50);
        String challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        assertThat(MatrixSsoTokens.pkceMatches(verifier, challenge)).isTrue();
        assertThat(MatrixSsoTokens.pkceMatches("b".repeat(50), challenge)).isFalse();
        assertThat(MatrixSsoTokens.pkceMatches("short", challenge)).isFalse();
        assertThat(MatrixSsoTokens.pkceMatches(null, challenge)).isFalse();
    }

    @Test
    void realClock_realisticValues() {
        var t = new MatrixSsoTokens(KEY);
        String c = t.issueCode("alice", "x".repeat(43), "https://site.example/_matrix/client/unstable/login/sso/callback/app-tuwunel");
                assertThat(t.redeemCode(c)).isPresent();
    }
}

package net.hugmesh.userbff.assistantsso;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Stateless signed codes and access tokens for the assistant's single sign-on (the same pattern as the Matrix
 * provider: an HMAC over the fields and an expiry, no server-side session). A code is single-use inside this
 * process and lives 60 seconds; an access token lives 5 minutes and is only good for the userinfo endpoint.
 */
@Component
public class AssistantSsoTokens {

    public static final String CODE_PREFIX = "asc_";
    public static final String ACCESS_PREFIX = "assso_";
    static final long CODE_TTL_SECONDS = 60;
    static final long ACCESS_TTL_SECONDS = 300;

    /** Who the person is, as the assistant should see them. */
    public record Identity(String subject, String username, String email, String name, String role) { }

    public record CodeClaims(Identity identity, String challenge, String redirectUri) { }

    private final byte[] key;
    private final Clock clock;
    private final Map<String, Long> spentCodes = new ConcurrentHashMap<>();

    @Autowired
    public AssistantSsoTokens(@Value("${app.assistant-sso.signing-key:}") String signingKey) {
        this(signingKey, Clock.systemUTC());
    }

    AssistantSsoTokens(String signingKey, Clock clock) {
        this.key = signingKey == null ? new byte[0] : signingKey.getBytes(StandardCharsets.UTF_8);
        this.clock = clock;
    }

    public boolean configured() {
        return key.length >= 32;
    }

    public String issueCode(Identity who, String challenge, String redirectUri) {
        return seal(CODE_PREFIX, CODE_TTL_SECONDS, nonce(), who.subject(), who.username(), who.email(), who.name(),
                who.role(), challenge, redirectUri);
    }

    public String issueAccessToken(Identity who) {
        return seal(ACCESS_PREFIX, ACCESS_TTL_SECONDS, who.subject(), who.username(), who.email(), who.name(), who.role());
    }

    public Optional<CodeClaims> redeemCode(String code) {
        Optional<String[]> f = open(CODE_PREFIX, code, 8);
        if (f.isEmpty()) {
            return Optional.empty();
        }
        long now = clock.millis();
        spentCodes.values().removeIf(exp -> exp < now);
        if (spentCodes.putIfAbsent(code, now + CODE_TTL_SECONDS * 1000) != null) {
            return Optional.empty();
        }
        String[] v = f.get();
        return Optional.of(new CodeClaims(new Identity(v[1], v[2], v[3], v[4], v[5]), v[6], v[7]));
    }

    public Optional<Identity> identityOf(String accessToken) {
        return open(ACCESS_PREFIX, accessToken, 5).map(v -> new Identity(v[0], v[1], v[2], v[3], v[4]));
    }

    public static boolean pkceMatches(String verifier, String challenge) {
        if (verifier == null || challenge == null || verifier.length() < 43 || verifier.length() > 128) {
            return false;
        }
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            String expected = Base64.getUrlEncoder().withoutPadding().encodeToString(d);
            return MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                    challenge.getBytes(StandardCharsets.US_ASCII));
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private String seal(String prefix, long ttlSeconds, String... fields) {
        StringBuilder sb = new StringBuilder();
        sb.append(clock.millis() / 1000 + ttlSeconds);
        for (String f : fields) {
            sb.append('.').append(b64(f.getBytes(StandardCharsets.UTF_8)));
        }
        String body = sb.toString();
        return prefix + body + "." + b64(mac(prefix + body));
    }

    private Optional<String[]> open(String prefix, String token, int fieldCount) {
        if (!configured() || token == null || !token.startsWith(prefix)) {
            return Optional.empty();
        }
        int cut = token.lastIndexOf('.');
        if (cut < 0) {
            return Optional.empty();
        }
        String body = token.substring(prefix.length(), cut);
        byte[] sig;
        try {
            sig = Base64.getUrlDecoder().decode(token.substring(cut + 1));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        if (!MessageDigest.isEqual(sig, mac(prefix + body))) {
            return Optional.empty();
        }
        String[] parts = body.split("\\.", -1);
        if (parts.length != fieldCount + 1) {
            return Optional.empty();
        }
        try {
            if (Long.parseLong(parts[0]) < clock.millis() / 1000) {
                return Optional.empty();
            }
            String[] out = new String[fieldCount];
            for (int i = 0; i < fieldCount; i++) {
                out[i] = new String(Base64.getUrlDecoder().decode(parts[i + 1]), StandardCharsets.UTF_8);
            }
            return Optional.of(out);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** Makes every code unique, so the spent-code ledger can never confuse two codes issued in the same second. */
    private static String nonce() {
        byte[] b = new byte[12];
        new java.security.SecureRandom().nextBytes(b);
        return b64(b);
    }

    private byte[] mac(String s) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(s.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String b64(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
}

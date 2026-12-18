package net.hugmesh.userbff.matrixsso;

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
 * The short-lived, signed values the Matrix sign-in provider hands out. Nothing is stored: a value is its own
 * proof, an HMAC-SHA256 over its fields under {@code app.matrix-sso.signing-key}, so any replica can verify what any
 * other replica issued.
 *
 * <ul>
 *   <li><b>authorization code</b> ({@code mxc_...}): who (the Matrix localpart), the PKCE challenge and the redirect
 *       URI it was issued for, and an expiry (60 s). Used once per replica (a small in-memory ledger; a replay on a
 *       DIFFERENT replica within the 60 s is still stopped by PKCE and the client secret).</li>
 *   <li><b>access token</b> ({@code mxsso_...}): who, and an expiry (5 min). It only ever opens the userinfo
 *       endpoint, which tells the homeserver the localpart; it is not a Matrix token and opens nothing else.</li>
 * </ul>
 */
@Component
public class MatrixSsoTokens {

    public static final String CODE_PREFIX = "mxc_";
    public static final String ACCESS_PREFIX = "mxsso_";
    static final String CONSENT_PREFIX = "mxk_";
    static final long CONSENT_TTL_SECONDS = 300;
    static final long CODE_TTL_SECONDS = 60;
    static final long ACCESS_TTL_SECONDS = 300;

    public record CodeClaims(String localpart, String challenge, String redirectUri) { }

    private final byte[] key;
    private final Clock clock;
    private final Map<String, Long> spentCodes = new ConcurrentHashMap<>();

    @Autowired
    public MatrixSsoTokens(@Value("${app.matrix-sso.signing-key:}") String signingKey) {
        this(signingKey, Clock.systemUTC());
    }

    MatrixSsoTokens(String signingKey, Clock clock) {
        this.key = signingKey == null ? new byte[0] : signingKey.getBytes(StandardCharsets.UTF_8);
        this.clock = clock;
    }

    public boolean configured() {
        return key.length >= 32;
    }

    public String issueCode(String localpart, String challenge, String redirectUri) {
        return seal(CODE_PREFIX, CODE_TTL_SECONDS, nonce(), localpart, challenge, redirectUri);
    }

    /** Proof that THIS signed-in person was shown the Allow page for THIS request: bound to the session's
     *  subject, the state and the PKCE challenge, valid five minutes. Lets the Allow button be a plain form POST. */
    public String issueConsent(String subject, String state, String challenge) {
        return seal(CONSENT_PREFIX, CONSENT_TTL_SECONDS, nonce(), subject, state, challenge);
    }

    public boolean consentValid(String token, String subject, String state, String challenge) {
        return open(CONSENT_PREFIX, token, 4)
                .filter(f -> f[1].equals(subject) && f[2].equals(state) && f[3].equals(challenge)).isPresent();
    }

    public String issueAccessToken(String localpart) {
        return seal(ACCESS_PREFIX, ACCESS_TTL_SECONDS, localpart);
    }

    /** Verify a code and spend it; empty when forged, expired, or already spent here. */
    public Optional<CodeClaims> redeemCode(String code) {
        Optional<String[]> f = open(CODE_PREFIX, code, 4);
        if (f.isEmpty()) {
            return Optional.empty();
        }
        long now = clock.millis();
        spentCodes.values().removeIf(exp -> exp < now);
        if (spentCodes.putIfAbsent(code, now + CODE_TTL_SECONDS * 1000) != null) {
            return Optional.empty();
        }
        return Optional.of(new CodeClaims(f.get()[1], f.get()[2], f.get()[3]));
    }

    /** The localpart an access token was issued for; empty when forged or expired. */
    public Optional<String> localpartOf(String accessToken) {
        return open(ACCESS_PREFIX, accessToken, 1).map(f -> f[0]);
    }

    /** RFC 7636 S256: BASE64URL(SHA256(verifier)) equals the challenge, compared in constant time. */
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

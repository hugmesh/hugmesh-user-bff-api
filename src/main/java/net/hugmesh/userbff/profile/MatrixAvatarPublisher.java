package net.hugmesh.userbff.profile;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import net.hugmesh.userbff.auth.CanonicalIdentityResolver;
import net.hugmesh.userbff.hsproxy.HsServiceTokenRow;
import net.hugmesh.userbff.hsproxy.HsTokenCustody;
import net.hugmesh.userbff.hsproxy.MintedToken;
import net.hugmesh.userbff.hsproxy.ServiceTokenBroker;

/**
 * Puts the caller's stored profile picture on their OWN Matrix account, so Matrix clients (NeoChat,
 * Element) show it: upload the bytes to the homeserver media repo, then set the profile
 * {@code avatar_url}. It acts as the caller with the SAME server-held, per-user homeserver token the
 * Matrix proxy injects (custody, minted on first use), so it can only ever touch the caller's own
 * account. Dark unless {@code avatar.matrix.publish.enabled=true} (NOT avatar.matrix.enabled, which switches the older, token-less upload stub and would make every upload fail); best effort: any failure is logged
 * (never the token or the bytes) and swallowed, because the picture is already stored and published
 * to Casdoor.
 */
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Spring constructor injection: the container owns these singleton collaborators and none is mutated after construction; a defensive copy of a bean is meaningless.")
@Service
public class MatrixAvatarPublisher {

    private static final Logger log = LoggerFactory.getLogger(MatrixAvatarPublisher.class);

    private final boolean enabled;
    private final WebClient matrix;
    private final HsTokenCustody custody;
    private final ServiceTokenBroker broker;
    private final CanonicalIdentityResolver identity;

    public MatrixAvatarPublisher(@Value("${avatar.matrix.publish.enabled:false}") boolean enabled,
                                 @Qualifier("matrixProxyWebClient") WebClient matrix,
                                 HsTokenCustody custody, ServiceTokenBroker broker,
                                 CanonicalIdentityResolver identity) {
        this.enabled = enabled;
        this.matrix = matrix;
        this.custody = custody;
        this.broker = broker;
        this.identity = identity;
    }

    public Mono<Void> publish(Jwt jwt, byte[] bytes, String contentType) {
        if (!enabled || bytes == null || bytes.length == 0 || !custody.cipherAvailable()) {
            return Mono.empty();
        }
        String owner = jwt.getSubject();
        return token(jwt, owner)
                .flatMap(tok -> upload(tok, bytes, contentType)
                        .flatMap(mxc -> whoami(tok).flatMap(user -> setAvatar(tok, user, mxc))))
                .onErrorResume(e -> {
                    log.warn("[matrix-avatar] could not set the Matrix profile picture: {}", e.toString());
                    return Mono.empty();
                })
                .then();
    }

    private Mono<String> token(Jwt jwt, String owner) {
        return custody.loadAccessToken(owner, HsServiceTokenRow.PLATFORM_MATRIX)
                .switchIfEmpty(Mono.defer(() -> identity.matrixLocalpart(jwt)
                        .flatMap(lp -> broker.mintMatrix(owner, lp)).map(MintedToken::accessToken)));
    }

    private Mono<String> upload(String token, byte[] bytes, String contentType) {
        MediaType type = contentType == null ? MediaType.APPLICATION_OCTET_STREAM : MediaType.parseMediaType(contentType);
        return matrix.post().uri("/_matrix/media/v3/upload?filename=avatar")
                .headers(h -> h.setBearerAuth(token)).contentType(type).bodyValue(bytes)
                .retrieve().bodyToMono(Map.class)
                .map(n -> String.valueOf(n.getOrDefault("content_uri", "")))
                .filter(s -> !s.isBlank());
    }

    private Mono<String> whoami(String token) {
        return matrix.get().uri("/_matrix/client/v3/account/whoami")
                .headers(h -> h.setBearerAuth(token)).retrieve().bodyToMono(Map.class)
                .map(n -> String.valueOf(n.getOrDefault("user_id", ""))).filter(s -> !s.isBlank());
    }

    private Mono<Void> setAvatar(String token, String userId, String mxc) {
        return matrix.put().uri(u -> u.path("/_matrix/client/v3/profile/{u}/avatar_url").build(userId))
                .headers(h -> h.setBearerAuth(token)).contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("avatar_url", mxc)).retrieve().toBodilessEntity()
                .doOnSuccess(r -> log.info("[matrix-avatar] profile picture set for {}", userId)).then();
    }
}

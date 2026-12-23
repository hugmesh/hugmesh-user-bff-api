package net.hugmesh.userbff.profile;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * An account an admin created with a first password may do nothing but change that password (and sign out / be told
 * so) until it has. Every other {@code /bff/**} call from such an account answers 403
 * {@code {"error":"password_change_required"}}. The flag is read from Casdoor and cached for 15 seconds per user.
 */
@Component
public class PasswordChangeRequiredFilter implements WebFilter, Ordered {

    static final Set<String> ALLOWED = Set.of("/bff/user/profile/password", "/bff/user/profile/password/initial", "/bff/user/profile/password/required",
            "/bff/session", "/bff/me", "/bff/logout", "/bff/login");
    private static final long TTL_NANOS = Duration.ofSeconds(15).toNanos();

    private record Seen(boolean required, long at) {}

    private final org.springframework.beans.factory.ObjectProvider<ProfileService> profiles;
    private final ConcurrentMap<String, Seen> cache = new ConcurrentHashMap<>();

    public PasswordChangeRequiredFilter(org.springframework.beans.factory.ObjectProvider<ProfileService> profiles) {
        this.profiles = profiles;
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE - 10;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getPath().value();
        if (!path.startsWith("/bff/") || ALLOWED.contains(path)) {
            if ("/bff/user/profile/password".equals(path) || "/bff/user/profile/password/initial".equals(path)) {
                // the change itself clears the flag; drop the cached "required" so the next call is not refused
                return ReactiveSecurityContextHolder.getContext().map(c -> c.getAuthentication())
                        .filter(a -> a != null && a.getPrincipal() instanceof Jwt)
                        .map(a -> ProfileController.usernameOf((Jwt) a.getPrincipal()))
                        .onErrorReturn("")
                        .defaultIfEmpty("")
                        .flatMap(u -> chain.filter(exchange).doFinally(x -> forget(u)));
            }
            return chain.filter(exchange);
        }
        return ReactiveSecurityContextHolder.getContext()
                .map(c -> c.getAuthentication())
                .filter(a -> a != null && a.getPrincipal() instanceof Jwt)
                .flatMap(a -> required(ProfileController.usernameOf((Jwt) a.getPrincipal())))
                .onErrorReturn(false)
                .defaultIfEmpty(false)
                .flatMap(req -> req ? deny(exchange) : chain.filter(exchange));
    }

    private Mono<Boolean> required(String username) {
        Seen s = cache.get(username);
        if (s != null && System.nanoTime() - s.at() < TTL_NANOS) {
            return Mono.just(s.required());
        }
        ProfileService service = profiles.getIfAvailable();
        if (service == null) {
            return Mono.just(false);
        }
        return Mono.defer(() -> service.mustChangePassword(username)).onErrorReturn(false).doOnNext(b -> {
            if (cache.size() > 5000) {
                cache.clear();
            }
            cache.put(username, new Seen(b, System.nanoTime()));
        });
    }

    /** Forget a user (called when they change their password). */
    void forget(String username) {
        cache.remove(username);
    }

    private static Mono<Void> deny(ServerWebExchange exchange) {
        exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        DataBuffer buf = exchange.getResponse().bufferFactory()
                .wrap("{\"error\":\"password_change_required\",\"message\":\"choose your own password first\"}".getBytes());
        return exchange.getResponse().writeWith(Mono.just(buf));
    }
}

package net.hugmesh.userbff.profile;

import java.net.URI;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import net.hugmesh.userbff.media.ImageSniffer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

/**
 * An account an administrator prepared for somebody from Discord carries their Discord name and the address of their
 * Discord picture. The first time that person opens their profile here, both are copied into it, through the same
 * checks as a name they type and a picture they upload. Never over something they already have, and only from
 * Discord's own picture server. Best effort: a profile without them is still a profile.
 */
@Component
public class DiscordProfileImport {

    static final String HOST = "cdn.discordapp.com";
    static final int MAX_BYTES = 2 * 1024 * 1024;
    private static final int REMEMBERED = 10_000;
    private static final Logger log = LoggerFactory.getLogger(DiscordProfileImport.class);

    private final ProfileService profiles;
    private final AvatarService avatars;
    private final CasdoorUserClient casdoor;
    private final WebClient http;
    /** Who was looked at already, so that people without a picture do not cost a question on every page. */
    private final Set<String> seen = Collections.synchronizedSet(Collections.newSetFromMap(new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
            return size() > REMEMBERED;
        }
    }));

    @Autowired
    public DiscordProfileImport(ProfileService profiles, AvatarService avatars, CasdoorUserClient casdoor) {
        // This client follows no redirect, so the address checked is the address read.
        this(profiles, avatars, casdoor, WebClient.builder()
                .codecs(c -> c.defaultCodecs().maxInMemorySize(MAX_BYTES)).build());
    }

    DiscordProfileImport(ProfileService profiles, AvatarService avatars, CasdoorUserClient casdoor, WebClient http) {
        this.profiles = profiles;
        this.avatars = avatars;
        this.casdoor = casdoor;
        this.http = http;
    }

    /** True when a picture was copied (the caller then publishes it, which also ends this for good). */
    public Mono<Boolean> run(String owner, String username, String domain, UserProfile now) {
        if (username == null || username.isBlank() || now.avatarUrl() != null && !now.avatarUrl().isBlank() || !seen.add(owner)) {
            return Mono.just(false);
        }
        return casdoor.linkOf(username, "avatar")
                .flatMap(url -> url.isPresent() && fromDiscord(url.get())
                        ? name(owner, username, domain, now).then(picture(owner, domain, URI.create(url.get()))) : Mono.just(false))
                .timeout(Duration.ofSeconds(8))
                .onErrorResume(e -> {
                    log.warn("[discord-profile] nothing copied: {}", e.toString());
                    return Mono.just(false);
                });
    }

    static boolean fromDiscord(String url) {
        try {
            URI u = URI.create(url);
            return "https".equals(u.getScheme()) && HOST.equals(u.getRawAuthority());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private Mono<Void> name(String owner, String username, String domain, UserProfile now) {
        if (now.displayName() != null && !now.displayName().isBlank()) {
            return Mono.empty();
        }
        return casdoor.linkOf(username, "displayName")
                .filter(n -> n.isPresent() && !n.get().isBlank())
                .flatMap(n -> profiles.save(owner, username, new UserProfile(owner, now.gender(), now.pronouns(), now.timezone(),
                        n.get(), now.visibility(), now.vanitySubdomainEnabled(), null,
                        n.get().chars().allMatch(c -> c < 128) ? now.screenReaderName() : username, null), domain))
                .onErrorResume(e -> Mono.empty())      // a name this mesh does not allow: they choose one themselves
                .then();
    }

    private Mono<Boolean> picture(String owner, String domain, URI from) {
        return http.get().uri(from).retrieve().bodyToMono(byte[].class).flatMap(bytes -> {
            String type = ImageSniffer.detect(bytes);
            return type == null ? Mono.just(false) : avatars.uploadAndStore(owner, bytes, type, domain).thenReturn(true);
        }).defaultIfEmpty(false);
    }
}

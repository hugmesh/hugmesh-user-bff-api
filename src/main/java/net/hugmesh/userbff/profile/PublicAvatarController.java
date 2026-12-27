package net.hugmesh.userbff.profile;

import java.util.Set;
import java.util.regex.Pattern;

import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;

/**
 * The profile picture by its unguessable serve handle, readable WITHOUT a session.
 *
 * <p>Other services show a person's picture from the OIDC {@code picture} claim, a URL their
 * own server (or a browser that is not signed in here) fetches, so it cannot require this
 * BFF's cookie. The handle is the capability: a random UUID minted per owner
 * ({@code ensureAvatarRef}), never derived from a name or subject, so it cannot be
 * enumerated. Only a raster type that cleared the upload-time sniff and moderation is served;
 * any miss is one uniform 404.
 */
@RestController
@RequestMapping("/bff/user/avatar/public")
public class PublicAvatarController {

    private static final Pattern REF_SHAPE = Pattern.compile("^[0-9a-fA-F-]{36}$");
    /** The raster types this route serves; the member directory offers a picture only of these. */
    static final Set<String> SERVEABLE =
            Set.of("image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp");

    private final UserProfileRepository profiles;

    public PublicAvatarController(UserProfileRepository profiles) {
        this.profiles = profiles;
    }

    @io.swagger.v3.oas.annotations.responses.ApiResponse(responseCode = "200",
            description = "The picture, typed by the content type recorded at upload.",
            content = @io.swagger.v3.oas.annotations.media.Content(mediaType = "image/*",
                    schema = @io.swagger.v3.oas.annotations.media.Schema(type = "string", format = "binary")))
    @GetMapping("/{ref}")
    public Mono<ResponseEntity<byte[]>> serve(@PathVariable String ref) {
        if (ref == null || !REF_SHAPE.matcher(ref).matches()) {
            return Mono.error(ApiException.notFound("avatar not found"));
        }
        return profiles.findAvatarBodyByRef(ref)
                .filter(r -> r.bytes() != null && r.bytes().length > 0)
                .map(PublicAvatarController::toResponse)
                .switchIfEmpty(Mono.error(ApiException.notFound("avatar not found")));
    }

    /** One avatar row as a response: only a raster type that cleared the upload sniff is served, else a uniform 404. */
    private static ResponseEntity<byte[]> toResponse(UserProfileRepository.AvatarBodyForRef r) {
        String type = r.contentType() == null || r.contentType().isBlank()
                ? MediaType.IMAGE_PNG_VALUE : r.contentType();
        return SERVEABLE.contains(type)
                ? ResponseEntity.ok().contentType(MediaType.parseMediaType(type))
                        .header("X-Content-Type-Options", "nosniff")
                        .header("Content-Security-Policy", "default-src 'none'")
                        .cacheControl(CacheControl.noCache())
                        .body(r.bytes())
                : ResponseEntity.<byte[]>notFound().build();
    }
}

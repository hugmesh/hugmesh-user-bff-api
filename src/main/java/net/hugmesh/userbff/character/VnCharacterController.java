package net.hugmesh.userbff.character;

import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.userbff.media.ImageSniffer;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * The member's own 2D characters. The owner is always the JWT subject. A definition is the character maker's own
 * JSON; it is checked to be an object of a sane size and otherwise kept as it came.
 */
@Tag(name = "Characters", description = "Your own 2D characters from the character maker.")
@RestController
@RequestMapping("/bff/user")
@PreAuthorize("hasRole('USER')")
public class VnCharacterController {

    static final int MAX_DEFINITION = 1_000_000;
    static final int MAX_PREVIEW = 300_000;
    static final int MAX_CHARACTERS = 50;
    private static final Pattern ID = Pattern.compile("[0-9a-f-]{36}");
    private static final ObjectMapper JSON = new ObjectMapper();

    /** Which character was stored. */
    public record Saved(String id) {
    }

    private record Character(String name, String definition) {
    }

    private final VnCharacterStore store;

    public VnCharacterController(VnCharacterStore store) {
        this.store = store;
    }

    @Operation(summary = "My characters; the first one is in use.", operationId = "vnCharacterList")
    @GetMapping("/vn-characters")
    public Flux<VnCharacterStore.Item> list(@AuthenticationPrincipal Jwt jwt) {
        return store.list(jwt.getSubject());
    }

    @Operation(summary = "The character in use, as the character maker stored it. 404 when there is none.", operationId = "vnCharacterActive")
    @GetMapping(value = "/vn-character/active", produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> active(@AuthenticationPrincipal Jwt jwt) {
        return store.active(jwt.getSubject())
                .map(d -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(d))
                .switchIfEmpty(missing());
    }

    @Operation(summary = "Store the character in use; the first save makes it.", operationId = "vnCharacterSave")
    @PutMapping(value = "/vn-character", consumes = MediaType.APPLICATION_JSON_VALUE)
    public Mono<Saved> save(@AuthenticationPrincipal Jwt jwt, @RequestBody String body) {
        String owner = jwt.getSubject();
        return read(body).flatMap(c -> store.saveActive(owner, c.name(), c.definition())
                .switchIfEmpty(Mono.defer(() -> store.add(owner, c.name(), c.definition())))).map(Saved::new);
    }

    @Operation(summary = "Add another character and use it.", operationId = "vnCharacterAdd")
    @PostMapping(value = "/vn-characters", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    public Mono<Saved> add(@AuthenticationPrincipal Jwt jwt, @RequestBody String body) {
        String owner = jwt.getSubject();
        return read(body).flatMap(c -> store.count(owner).flatMap(n -> n >= MAX_CHARACTERS
                ? Mono.error(ApiException.unprocessable("you can keep " + MAX_CHARACTERS + " characters; delete one first"))
                : store.add(owner, c.name(), c.definition()))).map(Saved::new);
    }

    @Operation(summary = "One of my characters, as the character maker stored it.", operationId = "vnCharacterGet")
    @GetMapping(value = "/vn-characters/{id}", produces = MediaType.APPLICATION_JSON_VALUE)
    public Mono<ResponseEntity<String>> get(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        return known(id).flatMap(i -> store.definition(jwt.getSubject(), i))
                .map(d -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(d))
                .switchIfEmpty(missing());
    }

    @Operation(summary = "Use this character.", operationId = "vnCharacterUse")
    @PutMapping("/vn-characters/{id}/active")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> use(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        return done(known(id).flatMap(i -> store.use(jwt.getSubject(), i)));
    }

    @Operation(summary = "Delete one of my characters.", operationId = "vnCharacterDelete")
    @DeleteMapping("/vn-characters/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> delete(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        return done(known(id).flatMap(i -> store.delete(jwt.getSubject(), i)));
    }

    @Operation(summary = "Store the small picture of a character for my own list.", operationId = "vnCharacterPutPreview")
    @PutMapping(value = "/vn-characters/{id}/preview", consumes = {MediaType.IMAGE_PNG_VALUE, "image/webp", MediaType.IMAGE_JPEG_VALUE})
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> putPreview(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, @RequestBody byte[] picture) {
        if (picture.length > MAX_PREVIEW || ImageSniffer.detect(picture) == null) {
            return Mono.error(ApiException.badRequest("the picture must be a PNG, WebP or JPEG of at most 300 kB"));
        }
        return done(known(id).flatMap(i -> store.putPreview(jwt.getSubject(), i, picture)));
    }

    @Operation(summary = "The small picture of one of my characters.", operationId = "vnCharacterPreview")
    @ApiResponse(responseCode = "200", description = "The picture, in the format it was stored in.",
            content = @Content(mediaType = "image/*", schema = @Schema(type = "string", format = "binary")))
    @GetMapping("/vn-characters/{id}/preview")
    public Mono<ResponseEntity<byte[]>> preview(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        return known(id).flatMap(i -> store.preview(jwt.getSubject(), i))
                .map(b -> ResponseEntity.ok().contentType(MediaType.parseMediaType(ImageSniffer.detect(b)))
                        .header("X-Content-Type-Options", "nosniff").header("Content-Security-Policy", "default-src 'none'")
                        .cacheControl(CacheControl.noStore()).body(b))
                .switchIfEmpty(missing());
    }

    private static Mono<String> known(String id) {
        return ID.matcher(id).matches() ? Mono.just(id) : missing();
    }

    private static Mono<Void> done(Mono<Boolean> change) {
        return change.flatMap(ok -> ok ? Mono.empty() : missing());
    }

    private static <T> Mono<T> missing() {
        return Mono.error(ApiException.notFound("character not found"));
    }

    private static Mono<Character> read(String body) {
        if (body.length() > MAX_DEFINITION) {
            return Mono.error(ApiException.badRequest("the character is larger than " + MAX_DEFINITION + " characters"));
        }
        try {
            JsonNode node = JSON.readTree(body);
            // Postgres text cannot hold a zero character, and no character needs one.
            if (node == null || !node.isObject() || body.contains("\\u0000")) {
                return Mono.error(ApiException.badRequest("a character must be a JSON object"));
            }
            String name = node.path("name").asText("").strip();
            return Mono.just(new Character(name.isEmpty() ? "My character" : name.substring(0, Math.min(120, name.length())), body));
        } catch (JsonProcessingException e) {
            return Mono.error(ApiException.badRequest("a character must be a JSON object"));
        }
    }
}

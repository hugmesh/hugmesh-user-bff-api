package net.hugmesh.userbff;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import net.hugmesh.commons.testsupport.PostgresTestSupport;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * DETERMINISTIC OpenAPI SPEC DUMP — the CI-friendly replacement for the old
 * {@code gen:fetch} (which curled a manually-run server). This boots the full
 * application context under the {@code test} profile (where {@code /v3/api-docs} is
 * PUBLIC — see {@link net.hugmesh.userbff.config.SecurityConfig#devFilterChain}),
 * GETs the springdoc-generated OpenAPI 3 document, normalizes it to a STABLE byte
 * form (alphabetically-sorted keys + 2-space pretty print + trailing newline), and
 * writes it to a committed path.
 *
 * <p><b>Why a test, not a server:</b> the spec is produced as an ordinary build
 * artefact during {@code ./mvnw test} — no port to bind, no token, no running BFF,
 * no curl. The platform ng-openapi-gen typed client in the paired hugmesh-user-ui
 * consumes the COMMITTED copy of this file (the UI repo carries its own copy as the
 * ng-openapi-gen {@code input}); the docs pipeline reads the same artefact.
 *
 * <p><b>Determinism:</b> springdoc emits keys in a non-deterministic order across
 * runs/JVMs, which would produce noisy diffs. {@link SerializationFeature#ORDER_MAP_ENTRIES_BY_KEYS}
 * re-serializes every object with sorted keys, so re-running the dump on an UNCHANGED
 * API yields a byte-identical file (idempotent). A change to any endpoint/DTO is the
 * ONLY thing that moves the file — which is exactly the review signal we want.
 *
 * <p><b>Drift guard (DEFAULT, not optional):</b> with no flag this test ASSERTS that the
 * committed file already matches the live API, and fails naming the refresh command if it
 * does not. To refresh, pass {@code -Dopenapi.spec.write=true} and commit the result.
 *
 * <p><b>Why the default is "assert", learned the hard way:</b> it used to be the reverse —
 * write-and-pass by default, assert behind an opt-in {@code -Dopenapi.spec.check=true} meant
 * for "a CI verify lane". Nothing ever wired it: the flag's only occurrence in this repo was
 * the line that read it. So every {@code ./mvnw test} rewrote this committed contract and went
 * green, and drift was visible only to someone who happened to notice a dirty working tree.
 * A guard that must be opted into is a guard that does not run.
 *
 * <p>Mirrors {@link UserBffApplicationContextTest}: same {@code test} profile, the
 * {@link PostgresTestSupport} Testcontainers Postgres schema, and a mocked
 * {@link ReactiveJwtDecoder} (no live Casdoor issuer is contacted).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
@ActiveProfiles("test")
class OpenApiSpecDumpTest extends PostgresTestSupport {

    /** Committed spec path (repo-relative; the test runs with cwd = module root). */
    private static final Path SPEC_PATH = Path.of("src", "main", "resources", "openapi", "openapi.json");

    private static final ObjectMapper STABLE_MAPPER = new ObjectMapper()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
            .enable(SerializationFeature.INDENT_OUTPUT);

    @Autowired WebTestClient client;

    /** No live Casdoor issuer in CI — mock the reactive JWT decoder so the oauth2
     *  resource-server wiring is satisfied without a network call (matches the
     *  context-load smoke test). */
    @MockitoBean ReactiveJwtDecoder reactiveJwtDecoder;

    @Test
    void dumpsDeterministicOpenApiSpec() throws Exception {
        // The Accept: application/json header is REQUIRED. springdoc-webflux's
        // openApiResource only renders the spec for the JSON media type; a default
        // (*/*) Accept falls through to an empty `{}` text/plain body. This was the
        // one piece of friction in standing the mechanism up.
        String raw = client.get().uri("/v3/api-docs")
                .accept(MediaType.APPLICATION_JSON)
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class)
                .returnResult()
                .getResponseBody();

        assertThat(raw).as("springdoc must serve a non-empty /v3/api-docs").isNotBlank();

        // Re-serialize with sorted keys + indentation so the on-disk form is stable
        // across runs/JVMs (springdoc's own key order is not guaranteed).
        JsonNode tree = STABLE_MAPPER.readTree(raw);
        String stable = STABLE_MAPPER.writeValueAsString(tree) + "\n";

        // Sanity: the document must describe the BFF surface, not an empty shell.
        assertThat(tree.path("openapi").asText()).startsWith("3.");
        assertThat(tree.path("paths").fieldNames())
                .toIterable()
                .as("the user BFF surface must be present in the dumped spec")
                .anyMatch(p -> p.startsWith("/bff/user"));

        // The BFF-owned MediaPoisonMode contract enum MUST survive into the spec —
        // it is the exported vocabulary UI clients pin their unions to. It is
        // registered via an OpenApiCustomizer precisely because a Components set on
        // the base OpenAPI bean is silently REPLACED by springdoc's scanned models
        // (observed: the schema vanished from the dump); this assertion turns any
        // regression of that export into a hard test failure instead of quiet drift.
        JsonNode poisonSchema = tree.path("components").path("schemas").path("MediaPoisonMode");
        assertThat(poisonSchema.isMissingNode())
                .as("components.schemas.MediaPoisonMode must be exported in the spec")
                .isFalse();
        List<String> poisonEnum = new ArrayList<>();
        poisonSchema.path("enum").forEach(n -> poisonEnum.add(n.asText()));
        assertThat(poisonEnum)
                .as("MediaPoisonMode enum must be exactly the user-facing vocabulary")
                .containsExactly("off", "low", "medium", "high");

        // Two controllers each declare a nested record PreferenceUpsert with DIFFERENT shapes;
        // unnamed they collapsed into one schema and one PUT body was typed as the other's.
        JsonNode schemas = tree.path("components").path("schemas");
        assertThat(schemas.has("PreferenceUpsert"))
                .as("the ambiguous PreferenceUpsert schema name must not come back").isFalse();
        assertThat(fieldNames(schemas.path("NotificationPreferenceUpsert").path("properties")))
                .containsExactlyInAnyOrder("category", "enabled");
        assertThat(fieldNames(schemas.path("UserPreferenceUpsert").path("properties")))
                .containsExactlyInAnyOrder("key", "value");
        assertThat(tree.path("paths").path("/bff/user/notification-preferences").path("put")
                .path("requestBody").path("content").path("application/json").path("schema")
                .path("$ref").asText())
                .isEqualTo("#/components/schemas/NotificationPreferenceUpsert");

        // ng-openapi-gen turns a `*/*` response into `responseType: 'blob'`, so a JSON answer
        // labelled `*/*` reaches the user-ui typed client as a Blob, not a parsed object
        // (hugmesh-user-bff-api#29: refreshing user-ui's copy of this spec broke 37 Karma tests).
        // Every response must name a concrete media type; JSON is the default.
        List<String> wildcardResponses = new ArrayList<>();
        List<String> bytesAsJson = new ArrayList<>();
        tree.path("paths").fields().forEachRemaining(path ->
                path.getValue().fields().forEachRemaining(op ->
                        op.getValue().path("responses").fields().forEachRemaining(resp -> {
                            String where = op.getKey().toUpperCase(java.util.Locale.ROOT)
                                    + " " + path.getKey() + " " + resp.getKey();
                            JsonNode content = resp.getValue().path("content");
                            if (content.has("*/*")) {
                                wildcardResponses.add(where);
                            }
                            // The reverse mistake: raw bytes (an image) labelled as JSON would
                            // make the typed client try to parse a picture.
                            String format = content.path("application/json").path("schema").path("format").asText();
                            if ("byte".equals(format) || "binary".equals(format)) {
                                bytesAsJson.add(where);
                            }
                        })));
        assertThat(wildcardResponses)
                .as("responses typed */* (ng-openapi-gen reads them as Blob)")
                .isEmpty();
        assertThat(bytesAsJson)
                .as("byte responses typed application/json (they need their own media type)")
                .isEmpty();

        // ASSERT BY DEFAULT; write only when explicitly asked. The inverse — write-and-pass by
        // default, assert behind an opt-in flag — is what let this contract rot: every
        // `./mvnw test` rewrote the file and went green, so drift was only ever visible to
        // someone who happened to notice a dirty working tree. Refreshing is now a deliberate act.
        if (!Boolean.getBoolean("openapi.spec.write")) {
            assertThat(Files.exists(SPEC_PATH))
                    .as("committed spec %s is MISSING — regenerate with "
                            + "`./mvnw -Dtest=OpenApiSpecDumpTest -Dopenapi.spec.write=true test`", SPEC_PATH)
                    .isTrue();
            String committed = Files.readString(SPEC_PATH, StandardCharsets.UTF_8);
            assertThat(committed)
                    .as("committed %s is STALE — the API changed but the contract the ng-openapi-gen "
                            + "typed clients and the docs pipeline consume did not. Regenerate with "
                            + "`./mvnw -Dtest=OpenApiSpecDumpTest -Dopenapi.spec.write=true test` "
                            + "and COMMIT the refreshed spec", SPEC_PATH)
                    .isEqualTo(stable);
            return;
        }

        Files.createDirectories(SPEC_PATH.getParent());
        Files.writeString(SPEC_PATH, stable, StandardCharsets.UTF_8);
    }

    private static List<String> fieldNames(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        return names;
    }
}

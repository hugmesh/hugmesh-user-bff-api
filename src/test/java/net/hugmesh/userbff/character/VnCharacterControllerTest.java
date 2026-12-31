package net.hugmesh.userbff.character;

import net.hugmesh.commons.testsupport.PostgresTestSupport;
import net.hugmesh.userbff.support.PostgresSliceTestConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.ActiveProfiles;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The controller on the real store and the real changelog. */
@DataR2dbcTest
@ActiveProfiles("test")
@Import({PostgresSliceTestConfig.class, VnCharacterStore.class, VnCharacterController.class})
class VnCharacterControllerTest extends PostgresTestSupport {

    private static final byte[] PNG = {(byte) 0x89, 'P', 'N', 'G', 13, 10, 26, 10, 0, 0, 0, 0};

    @Autowired VnCharacterController api;

    private static Jwt as(String who) {
        return Jwt.withTokenValue("t").header("alg", "none").subject(who).build();
    }

    private static String character(String name) {
        return "{\"name\":\"" + name + "\",\"packId\":\"p\",\"slots\":{}}";
    }

    @Test
    void savingTwiceKeepsOneCharacterAndItComesBackAsItWas() {
        Jwt me = as("one");
        assertThatThrownBy(() -> api.active(me).block()).hasMessageContaining("not found");
        String id = api.save(me, character("Mochi")).block().id();
        assertThat(api.save(me, character("Mochi 2")).block().id()).isEqualTo(id);
        assertThat(api.active(me).block().getBody()).isEqualTo(character("Mochi 2"));
        assertThat(api.list(me).map(VnCharacterStore.Item::name).collectList().block()).containsExactly("Mochi 2");
    }

    @Test
    void switchingAndDeletingCharacters() {
        Jwt me = as("many");
        String a = api.add(me, character("A")).block().id();
        String b = api.add(me, character("B")).block().id();
        assertThat(api.active(me).block().getBody()).isEqualTo(character("B"));
        api.use(me, a).block();
        api.save(me, character("A2")).block();
        assertThat(api.list(me).map(VnCharacterStore.Item::name).collectList().block()).containsExactly("A2", "B");
        api.delete(me, a).block();
        assertThat(api.list(me).map(VnCharacterStore.Item::id).collectList().block()).containsExactly(b);
    }

    @Test
    void nobodyReachesAnotherMembersCharacter() {
        String id = api.add(as("owner"), character("Mine")).block().id();
        api.putPreview(as("owner"), id, PNG).block();
        assertThat(api.preview(as("owner"), id).block().getBody()).isEqualTo(PNG);
        assertThat(api.list(as("owner")).blockFirst().preview()).isTrue();
        assertThat(api.get(as("owner"), id).block().getBody()).isEqualTo(character("Mine"));
        Jwt other = as("other");
        assertThatThrownBy(() -> api.get(other, id).block()).hasMessageContaining("not found");
        assertThat(api.list(other).collectList().block()).isEmpty();
        assertThatThrownBy(() -> api.use(other, id).block()).hasMessageContaining("not found");
        assertThatThrownBy(() -> api.delete(other, id).block()).hasMessageContaining("not found");
        assertThatThrownBy(() -> api.preview(other, id).block()).hasMessageContaining("not found");
        assertThatThrownBy(() -> api.putPreview(other, id, PNG).block()).hasMessageContaining("not found");
        assertThat(api.list(as("owner")).collectList().block()).hasSize(1);
    }

    @Test
    void whatIsRefused() {
        Jwt me = as("bad");
        for (String body : new String[] {"[]", "{", "\"x\"", "{\"name\":\"a\\u0000\"}", "{\"x\":\"" + "y".repeat(1_000_000) + "\"}"}) {
            assertThatThrownBy(() -> api.save(me, body).block()).as(body.substring(0, 1)).hasMessageContaining("character");
        }
        String id = api.add(me, "{\"name\":\"" + "n".repeat(200) + "\"}").block().id();
        assertThat(api.list(me).blockFirst().name()).hasSize(120);
        assertThatThrownBy(() -> api.putPreview(me, id, "<svg/>".getBytes()).block()).hasMessageContaining("PNG");
        for (int i = 1; i < VnCharacterController.MAX_CHARACTERS; i++) {
            api.add(me, character("c" + i)).block();
        }
        assertThatThrownBy(() -> api.add(me, character("one too many")).block()).hasMessageContaining("delete one first");
    }
}

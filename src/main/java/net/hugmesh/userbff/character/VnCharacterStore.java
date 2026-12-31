package net.hugmesh.userbff.character;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * A member's 2D characters ({@code vn_character}). Every statement names the owner, so nobody reaches another
 * member's row. The character in use is the one used last.
 */
@Repository
public class VnCharacterStore {

    /** One line of the member's list. */
    public record Item(String id, String name, LocalDateTime updatedAt, boolean preview) {
    }

    private final DatabaseClient db;

    public VnCharacterStore(DatabaseClient db) {
        this.db = db;
    }

    /** The one in use comes first. */
    public Flux<Item> list(String owner) {
        return db.sql("SELECT id, name, updated_at, CASE WHEN preview IS NULL THEN 0 ELSE 1 END AS shown "
                        + "FROM vn_character WHERE owner_subject = :o ORDER BY used_at DESC, id")
                .bind("o", owner)
                .map((row, meta) -> new Item(row.get("id", String.class), row.get("name", String.class),
                        row.get("updated_at", LocalDateTime.class), Integer.valueOf(1).equals(row.get("shown", Integer.class))))
                .all();
    }

    public Mono<Long> count(String owner) {
        return db.sql("SELECT count(*) AS n FROM vn_character WHERE owner_subject = :o").bind("o", owner)
                .map((row, meta) -> row.get("n", Long.class)).one();
    }

    public Mono<String> active(String owner) {
        return db.sql("SELECT definition FROM vn_character WHERE owner_subject = :o ORDER BY used_at DESC, id LIMIT 1")
                .bind("o", owner).map((row, meta) -> row.get("definition", String.class)).one();
    }

    public Mono<String> definition(String owner, String id) {
        return db.sql("SELECT definition FROM vn_character WHERE id = :i AND owner_subject = :o")
                .bind("i", id).bind("o", owner).map((row, meta) -> row.get("definition", String.class)).one();
    }

    /** Add a character and use it. */
    public Mono<String> add(String owner, String name, String definition) {
        String id = UUID.randomUUID().toString();
        LocalDateTime now = now();
        return db.sql("INSERT INTO vn_character (id, owner_subject, name, definition, used_at, updated_at) "
                        + "VALUES (:i, :o, :n, :d, :t, :t2)")
                .bind("i", id).bind("o", owner).bind("n", name).bind("d", definition).bind("t", now).bind("t2", now)
                .fetch().rowsUpdated().thenReturn(id);
    }

    /** Store the character in use; its id, or empty when the member has none yet. */
    public Mono<String> saveActive(String owner, String name, String definition) {
        return db.sql("SELECT id FROM vn_character WHERE owner_subject = :o ORDER BY used_at DESC, id LIMIT 1")
                .bind("o", owner).map((row, meta) -> row.get("id", String.class)).one()
                .flatMap(id -> db.sql("UPDATE vn_character SET name = :n, definition = :d, updated_at = :t "
                                + "WHERE id = :i AND owner_subject = :o")
                        .bind("n", name).bind("d", definition).bind("t", now()).bind("i", id).bind("o", owner)
                        .fetch().rowsUpdated().filter(n -> n > 0).map(n -> id));
    }

    public Mono<Boolean> use(String owner, String id) {
        return db.sql("UPDATE vn_character SET used_at = :t WHERE id = :i AND owner_subject = :o")
                .bind("t", now()).bind("i", id).bind("o", owner).fetch().rowsUpdated().map(n -> n > 0);
    }

    public Mono<Boolean> delete(String owner, String id) {
        return db.sql("DELETE FROM vn_character WHERE id = :i AND owner_subject = :o")
                .bind("i", id).bind("o", owner).fetch().rowsUpdated().map(n -> n > 0);
    }

    public Mono<Boolean> putPreview(String owner, String id, byte[] picture) {
        return db.sql("UPDATE vn_character SET preview = :p WHERE id = :i AND owner_subject = :o")
                .bind("p", picture).bind("i", id).bind("o", owner).fetch().rowsUpdated().map(n -> n > 0);
    }

    public Mono<byte[]> preview(String owner, String id) {
        return db.sql("SELECT preview FROM vn_character WHERE id = :i AND owner_subject = :o AND preview IS NOT NULL")
                .bind("i", id).bind("o", owner).map((row, meta) -> row.get("preview", byte[].class)).one();
    }

    private static LocalDateTime now() {
        return LocalDateTime.now(ZoneOffset.UTC);
    }
}

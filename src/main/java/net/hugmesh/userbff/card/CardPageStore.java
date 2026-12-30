package net.hugmesh.userbff.card;

import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Mono;

/**
 * The published card a member shows at their own address ({@code user_card_page}, one row per member).
 * Plain SQL that runs unchanged on Postgres and on the H2 test database: update first, insert if nothing
 * was updated.
 */
@Repository
public class CardPageStore {

    /** A chosen card: the slug it was published under, and its sanitised HTML. */
    public record Page(String slug, String html) {
    }

    private final DatabaseClient db;

    public CardPageStore(DatabaseClient db) {
        this.db = db;
    }

    public Mono<Page> find(String userId) {
        return db.sql("SELECT slug, html FROM user_card_page WHERE user_id = :u")
                .bind("u", userId)
                .map((row, meta) -> new Page(row.get("slug", String.class), row.get("html", String.class)))
                .one();
    }

    public Mono<Void> put(String userId, String slug, String html) {
        return db.sql("UPDATE user_card_page SET slug = :s, html = :h, updated_at = now() WHERE user_id = :u")
                .bind("s", slug).bind("h", html).bind("u", userId)
                .fetch().rowsUpdated()
                .flatMap(n -> n > 0 ? Mono.<Void>empty()
                        : db.sql("INSERT INTO user_card_page (user_id, slug, html) VALUES (:u, :s, :h)")
                                .bind("u", userId).bind("s", slug).bind("h", html)
                                .fetch().rowsUpdated().then());
    }

    public Mono<Long> delete(String userId) {
        return db.sql("DELETE FROM user_card_page WHERE user_id = :u").bind("u", userId).fetch().rowsUpdated();
    }
}

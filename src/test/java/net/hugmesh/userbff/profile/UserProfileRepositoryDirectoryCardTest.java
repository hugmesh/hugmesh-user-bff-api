package net.hugmesh.userbff.profile;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import net.hugmesh.userbff.profile.UserProfileRepository.DirectoryCard;
import net.hugmesh.userbff.support.TestDatabaseConfig;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The member directory's card read (hugmesh-generator#1565, phase 1) against the REAL changelog: many
 * owners in one query, only the card fields, a picture handle only when pixels are stored, and a card page
 * label only when the owner turned it on.
 */
@DataR2dbcTest
@Import({TestDatabaseConfig.class, UserProfileRepository.class})
class UserProfileRepositoryDirectoryCardTest {

    private static final byte[] PNG =
            new byte[] {(byte) 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};

    @Autowired UserProfileRepository repo;
    @Autowired UserProfileR2dbcRepository raw;

    @BeforeEach void clean() { raw.deleteAll().block(); }
    @AfterEach  void wipe()  { raw.deleteAll().block(); }

    @Test
    void reads_the_cards_of_many_owners_and_skips_owners_with_no_profile() {
        repo.save(new UserProfile("alice", "f", "she/her", "Europe/Paris", "Alice A.", "internal", false)).block();
        repo.save(new UserProfile("bob", null, null, null, "Bob", "internal", false)).block();

        List<DirectoryCard> cards = repo.directoryCards(List.of("alice", "bob", "nobody", "alice")).collectList().block();

        assertThat(cards).extracting(DirectoryCard::userId).containsExactlyInAnyOrder("alice", "bob");
        DirectoryCard alice = cards.stream().filter(c -> c.userId().equals("alice")).findFirst().orElseThrow();
        assertThat(alice.displayName()).isEqualTo("Alice A.");
        assertThat(alice.pronouns()).isEqualTo("she/her");
        assertThat(alice.avatarRef()).as("no picture stored").isNull();
        assertThat(alice.cardLabel()).as("card page not turned on").isNull();
    }

    @Test
    void a_stored_picture_gives_its_serve_handle_and_a_handle_without_pixels_gives_none() {
        repo.save(new UserProfile("erin", null, null, null, "Erin", "internal", false)).block();
        repo.updateAvatarUrl("erin", "mxc://home/pic", "default", PNG, "image/png").block();
        String ref = repo.ensureAvatarRef("erin", "default").block();

        repo.save(new UserProfile("frank", null, null, null, "Frank", "internal", false)).block();
        repo.ensureAvatarRef("frank", "default").block();

        List<DirectoryCard> cards = repo.directoryCards(List.of("erin", "frank")).collectList().block();
        assertThat(cards.stream().filter(c -> c.userId().equals("erin")).findFirst().orElseThrow().avatarRef())
                .isEqualTo(ref);
        assertThat(cards.stream().filter(c -> c.userId().equals("frank")).findFirst().orElseThrow().avatarRef())
                .isNull();
    }

    @Test
    void the_card_page_label_comes_only_when_the_owner_turned_it_on() {
        repo.save(new UserProfile("gwen", null, null, null, "Gwen", "public", true, "gwen")).block();
        assertThat(repo.directoryCards(List.of("gwen")).blockFirst().cardLabel()).isEqualTo("gwen");
    }

    @Test
    void no_owners_reads_nothing() {
        assertThat(repo.directoryCards(List.of()).collectList().block()).isEmpty();
        assertThat(repo.directoryCards(null).collectList().block()).isEmpty();
    }

    @Test
    void the_card_never_carries_gender_or_time_zone() {
        assertThat(DirectoryCard.class.getRecordComponents()).extracting(c -> c.getName())
                .containsExactly("userId", "displayName", "pronouns", "screenReaderName", "avatarRef", "cardLabel");
        assertThat(UserProfileR2dbcRepository.DIRECTORY_CARDS)
                .contains("NULL AS gender").contains("NULL AS timezone").contains("NULL AS avatar_body");
    }
}

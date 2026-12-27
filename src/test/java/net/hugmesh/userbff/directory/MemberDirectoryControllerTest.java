package net.hugmesh.userbff.directory;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.userbff.auth.AdminBffInternalClient;
import net.hugmesh.userbff.auth.AdminBffInternalClient.MeshUserView;
import net.hugmesh.userbff.profile.UserProfileRepository;
import net.hugmesh.userbff.profile.UserProfileRepository.DirectoryCard;
import net.hugmesh.userbff.security.PrincipalDomain;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The member directory's trust boundary in user-bff: the scope it forwards comes from the caller's VALIDATED
 * JWT and nothing the browser sends; a plain member is forwarded as their own domain, a SUPERADMIN as the
 * unscoped flag, an unresolved issuer as the non-matchable sentinel (admin-bff then fails closed); and the
 * per-subject rate limit answers 429 instead of reaching admin-bff.
 */
class MemberDirectoryControllerTest {

    static final DomainRegistry MULTI = new DomainRegistry(
            "https://id.brandx.example",
            "https://id.brandx.example=brandx,https://id.brandy.example=brandy");

    AdminBffInternalClient admin;
    UserProfileRepository profiles;
    MemberDirectoryController controller;

    @BeforeEach
    void setUp() {
        admin = mock(AdminBffInternalClient.class);
        when(admin.searchMeshUsers(any(), anyBoolean(), anyString(), anyInt()))
                .thenReturn(Mono.just(List.of(new MeshUserView("alice", "alice", "brandx", "member", "sub-alice", "google:alice@example.org"))));
        when(admin.lookupMeshUsers(any(), anyBoolean(), org.mockito.ArgumentMatchers.anyList()))
                .thenReturn(Mono.just(List.of(new MeshUserView("alice", "alice", "brandx", "admin", "sub-alice", "google:alice@example.org"))));
        when(admin.directoryDiscovery(anyString()))
                .thenReturn(Mono.just(new AdminBffInternalClient.DirectoryDiscovery(true)));
        profiles = mock(UserProfileRepository.class);
        when(profiles.directoryCards(org.mockito.ArgumentMatchers.anyCollection())).thenReturn(Flux.empty());
        controller = new MemberDirectoryController(admin, new PrincipalDomain(MULTI), new DirectoryRateLimiter(), profiles);
    }

    private static String any() {
        return org.mockito.ArgumentMatchers.any();
    }

    private static Jwt jwt(String issuer, String sub, Object roles) {
        Jwt.Builder b = Jwt.withTokenValue("t").header("alg", "none").subject(sub)
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(3600));
        if (issuer != null) b = b.claim("iss", issuer).issuer(issuer);
        if (roles != null) b = b.claim("roles", roles);
        return b.build();
    }

    @Test
    void a_member_is_forwarded_as_their_own_domain_and_never_as_a_superadmin() {
        StepVerifier.create(controller.search(jwt("https://id.brandx.example", "u1", List.of("user")), "ali", 10))
                .expectNextCount(1).verifyComplete();
        verify(admin).searchMeshUsers("brandx", false, "ali", 10);
    }

    @Test
    void another_domains_member_is_forwarded_as_that_other_domain() {
        StepVerifier.create(controller.search(jwt("https://id.brandy.example", "u2", List.of("user")), "ali", 10))
                .expectNextCount(1).verifyComplete();
        verify(admin).searchMeshUsers("brandy", false, "ali", 10);
    }

    @Test
    void a_superadmin_is_forwarded_unscoped() {
        StepVerifier.create(controller.search(jwt("https://id.brandx.example", "root", List.of("superadmin", "user")), "ali", 10))
                .expectNextCount(1).verifyComplete();
        verify(admin).searchMeshUsers(isNull(), eq(true), eq("ali"), eq(10));
    }

    @Test
    void an_unresolved_issuer_is_forwarded_as_the_deny_sentinel_not_as_unscoped() {
        StepVerifier.create(controller.search(jwt("https://evil.example", "u3", List.of("user")), "ali", 10))
                .expectNextCount(1).verifyComplete();
        verify(admin).searchMeshUsers("__deny__", false, "ali", 10);
        verify(admin, never()).searchMeshUsers(isNull(), eq(true), anyString(), anyInt());
    }

    @Test
    void past_the_rate_limit_the_answer_is_429_and_admin_bff_is_not_called() {
        Jwt who = jwt("https://id.brandx.example", "busy", List.of("user"));
        for (int i = 0; i < DirectoryRateLimiter.MAX_REQUESTS; i++) {
            StepVerifier.create(controller.search(who, "ali", 10)).expectNextCount(1).verifyComplete();
        }
        StepVerifier.create(controller.search(who, "ali", 10))
                .expectErrorSatisfies(e -> {
                    assertThat(e).isInstanceOf(ResponseStatusException.class);
                    assertThat(((ResponseStatusException) e).getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
                }).verify();
        verify(admin, org.mockito.Mockito.times(DirectoryRateLimiter.MAX_REQUESTS))
                .searchMeshUsers(anyString(), anyBoolean(), anyString(), anyInt());
    }

    @Test
    void the_limit_is_per_subject_and_the_window_slides() {
        long[] now = {0};
        Clock clock = new Clock() {
            public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(java.time.ZoneId z) { return this; }
            public Instant instant() { return Instant.ofEpochMilli(now[0]); }
            public long millis() { return now[0]; }
        };
        DirectoryRateLimiter l = new DirectoryRateLimiter(clock);
        for (int i = 0; i < DirectoryRateLimiter.MAX_REQUESTS; i++) assertThat(l.tryAcquire("a")).isTrue();
        assertThat(l.tryAcquire("a")).as("31st in the window").isFalse();
        assertThat(l.tryAcquire("b")).as("another subject is unaffected").isTrue();
        now[0] += DirectoryRateLimiter.WINDOW_MILLIS + 1;
        assertThat(l.tryAcquire("a")).as("the window slid").isTrue();
    }

    @Test
    void lookup_forwards_the_callers_scope_never_a_browser_named_one() {
        StepVerifier.create(controller.lookup(jwt("https://id.brandx.example", "u1", List.of("user")), List.of("alice", "bob")))
                .assertNext(l -> assertThat(l.get(0).roleGroup()).isEqualTo("admin")).verifyComplete();
        verify(admin).lookupMeshUsers("brandx", false, List.of("alice", "bob"));

        StepVerifier.create(controller.lookup(jwt("https://id.brandx.example", "root", List.of("superadmin")), List.of("alice")))
                .expectNextCount(1).verifyComplete();
        verify(admin).lookupMeshUsers(isNull(), eq(true), eq(List.of("alice")));

        StepVerifier.create(controller.lookup(jwt("https://evil.example", "u3", List.of("user")), List.of("alice")))
                .expectNextCount(1).verifyComplete();
        verify(admin).lookupMeshUsers("__deny__", false, List.of("alice"));
    }

    @Test
    void lookup_shares_the_rate_limit_with_search() {
        Jwt who = jwt("https://id.brandx.example", "mixed", List.of("user"));
        for (int i = 0; i < DirectoryRateLimiter.MAX_REQUESTS; i++) {
            StepVerifier.create(i % 2 == 0 ? controller.search(who, "ali", 10).then() : controller.lookup(who, List.of("alice")).then())
                    .verifyComplete();
        }
        StepVerifier.create(controller.lookup(who, List.of("alice")))
                .expectErrorSatisfies(e -> assertThat(((ResponseStatusException) e).getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS))
                .verify();
    }

    @Test
    void the_subject_id_is_shown_only_to_callers_who_manage_grants() {
        for (List<String> roles : List.of(List.of("admin", "user"), List.of("mod", "user"), List.of("superadmin"), List.of("games_admin", "user"), List.of("ROLE_WIKI_ADMIN"))) {
            StepVerifier.create(controller.search(jwt("https://id.brandx.example", "s-" + roles, roles), "ali", 10))
                    .assertNext(l -> {
                        assertThat(l.get(0).subject()).as("subject for %s", roles).isEqualTo("sub-alice");
                        assertThat(l.get(0).identity()).as("identity for %s", roles).isEqualTo("google:alice@example.org");
                    }).verifyComplete();
        }
        for (List<String> roles : List.of(List.of("user"), List.of("user", "games", "matrix"), List.<String>of())) {
            StepVerifier.create(controller.search(jwt("https://id.brandx.example", "p-" + roles, roles), "ali", 10))
                    .assertNext(l -> {
                        assertThat(l.get(0).subject()).as("subject for %s", roles).isNull();
                        assertThat(l.get(0).identity()).as("identity (an e-mail) for %s", roles).isNull();
                        assertThat(l.get(0).username()).isEqualTo("alice");   // the rest of the row is untouched
                    }).verifyComplete();
        }
        StepVerifier.create(controller.lookup(jwt("https://id.brandx.example", "plain", List.of("user")), List.of("alice")))
                .assertNext(l -> { assertThat(l.get(0).subject()).isNull(); assertThat(l.get(0).identity()).isNull(); }).verifyComplete();
    }

    @Test
    void a_member_changes_only_their_own_visibility_from_their_jwt_subject() {
        when(admin.setDirectoryHidden("u1", true))
                .thenReturn(Mono.just(new AdminBffInternalClient.DirectoryVisibility(true)));
        StepVerifier.create(controller.setVisibility(jwt("https://id.brandx.example", "u1", List.of("user")),
                        new MemberDirectoryController.VisibilityRequest(true)))
                .expectNext(new AdminBffInternalClient.DirectoryVisibility(true, true))
                .verifyComplete();
        org.mockito.Mockito.verify(admin).setDirectoryHidden("u1", true);
        org.mockito.Mockito.verify(admin, org.mockito.Mockito.never())
                .setDirectoryHidden(org.mockito.ArgumentMatchers.argThat(sub -> !"u1".equals(sub)),
                        org.mockito.ArgumentMatchers.anyBoolean());
    }

    @Test
    void reading_the_switch_asks_for_the_callers_own_subject() {
        when(admin.directoryVisibility("u2"))
                .thenReturn(Mono.just(new AdminBffInternalClient.DirectoryVisibility(false)));
        StepVerifier.create(controller.visibility(jwt("https://id.brandx.example", "u2", List.of("user"))))
                .expectNext(new AdminBffInternalClient.DirectoryVisibility(false, true))
                .verifyComplete();
        verify(admin).directoryDiscovery("brandx");
    }

    // ════════════════ avatars and cards on the rows (generator#1565, phase 1) ════════════════

    @Test
    void each_row_gets_the_persons_card_from_their_own_profile() {
        when(profiles.directoryCards(List.of("sub-alice"))).thenReturn(Flux.just(
                new DirectoryCard("sub-alice", "Alice A.", "she/her", "Alice A", "0b6c3f2e-0000-4000-8000-000000000001", "alice")));

        StepVerifier.create(controller.search(jwt("https://id.brandx.example", "u1", List.of("user")), "ali", 10))
                .assertNext(l -> {
                    MeshUserView r = l.get(0);
                    assertThat(r.displayName()).isEqualTo("Alice A.");
                    assertThat(r.pronouns()).isEqualTo("she/her");
                    assertThat(r.screenReaderName()).isEqualTo("Alice A");
                    assertThat(r.avatarUrl()).isEqualTo("/bff/user/avatar/public/0b6c3f2e-0000-4000-8000-000000000001");
                    assertThat(r.cardUrl()).isEqualTo("/bff/user/card/alice");
                    assertThat(r.subject()).as("the subject still goes only to grant managers").isNull();
                }).verifyComplete();
    }

    @Test
    void a_person_with_no_picture_or_no_card_page_gets_nulls_not_broken_links() {
        when(profiles.directoryCards(List.of("sub-alice"))).thenReturn(Flux.just(
                new DirectoryCard("sub-alice", null, null, null, null, null)));
        StepVerifier.create(controller.lookup(jwt("https://id.brandx.example", "u1", List.of("user")), List.of("alice")))
                .assertNext(l -> {
                    assertThat(l.get(0).avatarUrl()).isNull();
                    assertThat(l.get(0).cardUrl()).isNull();
                    assertThat(l.get(0).username()).isEqualTo("alice");
                }).verifyComplete();
    }

    @Test
    void a_person_with_no_profile_row_keeps_the_plain_row() {
        StepVerifier.create(controller.search(jwt("https://id.brandx.example", "u1", List.of("user")), "ali", 10))
                .assertNext(l -> {
                    assertThat(l.get(0).username()).isEqualTo("alice");
                    assertThat(l.get(0).displayName()).isNull();
                    assertThat(l.get(0).avatarUrl()).isNull();
                }).verifyComplete();
    }

    @Test
    void a_failed_profile_read_returns_the_rows_without_cards_instead_of_failing_the_search() {
        when(profiles.directoryCards(org.mockito.ArgumentMatchers.anyCollection()))
                .thenReturn(Flux.error(new IllegalStateException("db down")));
        StepVerifier.create(controller.search(jwt("https://id.brandx.example", "u1", List.of("user")), "ali", 10))
                .assertNext(l -> assertThat(l).extracting(MeshUserView::username).containsExactly("alice"))
                .verifyComplete();
    }

    @Test
    void cards_are_read_only_for_the_subjects_admin_bff_returned() {
        StepVerifier.create(controller.search(jwt("https://id.brandx.example", "u1", List.of("user")), "ali", 10))
                .expectNextCount(1).verifyComplete();
        verify(profiles).directoryCards(List.of("sub-alice"));
    }

    // ════════════════ the domain switch in the member's own settings ════════════════

    @Test
    void the_member_sees_when_their_domain_has_member_search_off() {
        when(admin.directoryVisibility("u2"))
                .thenReturn(Mono.just(new AdminBffInternalClient.DirectoryVisibility(false)));
        when(admin.directoryDiscovery("brandy"))
                .thenReturn(Mono.just(new AdminBffInternalClient.DirectoryDiscovery(false)));
        StepVerifier.create(controller.visibility(jwt("https://id.brandy.example", "u2", List.of("user"))))
                .expectNext(new AdminBffInternalClient.DirectoryVisibility(false, false))
                .verifyComplete();
    }

    @Test
    void the_domain_switch_is_unknown_for_a_superadmin_an_unresolved_issuer_or_a_failed_read() {
        when(admin.directoryVisibility(anyString()))
                .thenReturn(Mono.just(new AdminBffInternalClient.DirectoryVisibility(false)));
        StepVerifier.create(controller.visibility(jwt("https://id.brandx.example", "root", List.of("superadmin"))))
                .expectNext(new AdminBffInternalClient.DirectoryVisibility(false, null)).verifyComplete();
        StepVerifier.create(controller.visibility(jwt("https://evil.example", "u3", List.of("user"))))
                .expectNext(new AdminBffInternalClient.DirectoryVisibility(false, null)).verifyComplete();
        verify(admin, never()).directoryDiscovery("__deny__");

        when(admin.directoryDiscovery("brandx")).thenReturn(Mono.error(new IllegalStateException("404")));
        StepVerifier.create(controller.visibility(jwt("https://id.brandx.example", "u1", List.of("user"))))
                .expectNext(new AdminBffInternalClient.DirectoryVisibility(false, null)).verifyComplete();
    }
}

package net.hugmesh.userbff.profile;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.client.reactive.MockClientHttpRequest;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.ExchangeStrategies;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Verifies the {@link CasdoorUserClient}: in LIVE mode it issues the CONFIRMED
 * set-password / update-user(email) calls (recording {@link ExchangeFunction}
 * stub); in STUB mode (null WebClient) it makes no HTTP call but the reactive flow
 * still completes.
 *
 * <p>The wire shape pinned here was LIVE-VERIFIED (2026-07) against the compose
 * stack's Casdoor with a throwaway user:
 * <ul>
 *   <li>set-password accepts ONLY an urlencoded form (a JSON body of the same
 *       fields fails with "The user: / doesn't exist"), and verifies oldPassword
 *       even for admin-credential callers;</li>
 *   <li>update-user with the partial {@code {owner,name,email}} body REQUIRES
 *       {@code columns=email} (without it: "Display name cannot be empty"); with
 *       it the email is written and all other fields are preserved.</li>
 * </ul>
 * These assertions pin exactly that confirmed contract so a regression back to
 * JSON-encoding or a dropped columns param fails CI.
 */
class CasdoorUserClientTest {

    static class Recorder implements ExchangeFunction {
        final List<ClientRequest> requests = new ArrayList<>();
        final List<String> bodies = new ArrayList<>();
        final List<MediaType> contentTypes = new ArrayList<>();
        /** Response body served for every exchange — Casdoor answers HTTP 200 for
         *  refused operations too, so error cases are modelled here as 200+error. */
        String responseJson = "{\"status\":\"ok\"}";
        @Override public Mono<ClientResponse> exchange(ClientRequest request) {
            requests.add(request);
            MockClientHttpRequest sink = new MockClientHttpRequest(HttpMethod.POST, URI.create("http://casdoor.test"));
            request.writeTo(sink, ExchangeStrategies.withDefaults()).block();
            bodies.add(sink.getBodyAsString().block());
            contentTypes.add(sink.getHeaders().getContentType());
            return Mono.just(ClientResponse.create(HttpStatus.OK)
                    .header("Content-Type", "application/json").body(responseJson).build());
        }
        boolean hit(String suffix) { return requests.stream().anyMatch(r -> r.url().getPath().endsWith(suffix)); }
    }

    private CasdoorUserClient live(Recorder rec) {
        return new CasdoorUserClient(WebClient.builder().exchangeFunction(rec).build(), "hugmesh");
    }

    @Test
    void live_changePassword_callsSetPassword() {
        Recorder rec = new Recorder();
        live(rec).changePassword("alice", "old", "new").block();
        assertThat(rec.hit("/api/set-password")).isTrue();
    }

    @Test
    void live_changePassword_sendsUrlencodedForm_notJson() {
        // LIVE-CONFIRMED: Casdoor set-password reads ONLY the urlencoded form; a JSON
        // body of the same fields is rejected. Pin the encoding + all four fields.
        Recorder rec = new Recorder();
        live(rec).changePassword("alice", "old-pw", "new-pw").block();
        assertThat(rec.contentTypes.get(0)).isEqualTo(MediaType.APPLICATION_FORM_URLENCODED);
        assertThat(rec.bodies.get(0))
                .contains("userOwner=hugmesh")
                .contains("userName=alice")
                .contains("oldPassword=old-pw")
                .contains("newPassword=new-pw");
    }

    @Test
    void live_changeEmail_callsUpdateUser() {
        Recorder rec = new Recorder();
        live(rec).changeEmail("alice", "new@x.com").block();
        assertThat(rec.hit("/api/update-user")).isTrue();
        assertThat(rec.requests.get(0).url().getQuery()).contains("id=hugmesh/alice");
    }

    @Test
    void live_changeEmail_scopesWriteWithColumnsEmail() {
        // LIVE-CONFIRMED: without columns=email Casdoor full-object-validates the
        // partial body and rejects it ("Display name cannot be empty"); with it the
        // write touches ONLY the email column. Pin the param + the JSON partial body.
        Recorder rec = new Recorder();
        live(rec).changeEmail("alice", "new@x.com").block();
        assertThat(rec.requests.get(0).url().getQuery()).contains("columns=email");
        assertThat(rec.contentTypes.get(0)).isEqualTo(MediaType.APPLICATION_JSON);
        assertThat(rec.bodies.get(0))
                .contains("\"owner\":\"hugmesh\"")
                .contains("\"name\":\"alice\"")
                .contains("\"email\":\"new@x.com\"");
    }

    // ── Casdoor 200 + {"status":"error"} MUST propagate (the "reported success while
    //    the password never changed" regression) ─────────────────────────────────────

    @Test
    void live_changePassword_casdoorError_propagatesAsApiException() {
        // Casdoor answers HTTP 200 with status:"error" for a refused change (wrong old
        // password, unknown user). The pre-fix client logged a warning and completed
        // OK, so the controller acked "submitted" and the UI showed success while the
        // password never changed. Pin the propagation, message included.
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"error\",\"msg\":\"password or code is incorrect, "
                + "you have 4 remaining chances\"}";
        assertThatThrownBy(() -> live(rec).changePassword("alice", "wrong-old", "new-pw").block())
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("password or code is incorrect");
    }

    @Test
    void live_changePassword_casdoorErrorWithoutMsg_stillErrors() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"error\"}";
        assertThatThrownBy(() -> live(rec).changePassword("alice", "old", "new").block())
                .isInstanceOf(ApiException.class);
    }

    @Test
    void live_changeEmail_casdoorError_propagatesAsApiException() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"error\",\"msg\":\"Display name cannot be empty\"}";
        assertThatThrownBy(() -> live(rec).changeEmail("alice", "new@x.com").block())
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("Display name cannot be empty");
    }

    @Test
    void live_okResponses_completeWithoutError() {
        // The ok-path is unchanged by the error propagation: status:"ok" completes.
        Recorder rec = new Recorder();
        live(rec).changePassword("alice", "old", "new").block();
        live(rec).changeEmail("alice", "new@x.com").block();
        assertThat(rec.requests).hasSize(2);
    }

    @Test
    void stub_noHttpButCompletes() {
        CasdoorUserClient stub = new CasdoorUserClient(null, "hugmesh");
        assertThat(stub.enabled()).isFalse();
        // completes empty without throwing
        stub.changePassword("alice", "old", "new").block();
        stub.changeEmail("alice", "new@x.com").block();
    }

    // ── add-user: "already exists" is a TYPED answer, read from Casdoor's wording in one place ──
    /** Casdoor 3.80.0 controllers/user.go, English. */
    static final String CASDOOR_380_EXISTS = "The user: hugmesh/bob already exists";

    @Test
    void addUserRefusedAsAlreadyExistingIsTheTypedException() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"error\",\"msg\":\"" + CASDOOR_380_EXISTS + "\"}";
        assertThatThrownBy(() -> live(rec).addLinkedUser("bob", "", "", "discord", "777").block())
                .isInstanceOf(CasdoorUserClient.AlreadyExistsException.class)
                .hasMessageContaining(CASDOOR_380_EXISTS);
    }

    @Test
    void addUserRefusedForAnyOtherReasonIsNotTheTypedException() {
        for (String msg : new String[] {"The user: hugmesh/bob does not exist", "invalid name",
                "no error message from the IdP"}) {
            Recorder rec = new Recorder();
            rec.responseJson = "{\"status\":\"error\",\"msg\":\"" + msg + "\"}";
            assertThatThrownBy(() -> live(rec).addLinkedUser("bob", "", "", "discord", "777").block())
                    .as(msg).isInstanceOf(ApiException.class)
                    .isNotInstanceOf(CasdoorUserClient.AlreadyExistsException.class);
        }
    }

    @Test
    void otherRefusalsStayPlainApiExceptionsEvenWhenTheyMentionExisting() {
        // only add-user opts in: a refused password change keeps its ApiException contract
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"error\",\"msg\":\"" + CASDOOR_380_EXISTS + "\"}";
        assertThatThrownBy(() -> live(rec).changePassword("bob", "old", "new").block())
                .isInstanceOf(ApiException.class);
    }

    @Test
    void addUserAsksCasdoorToAnswerInEnglishSoTheWordingMatches() {
        Recorder rec = new Recorder();
        live(rec).addLinkedUser("bob", "", "", "discord", "777").block();
        assertThat(rec.requests.get(0).headers().getFirst("Accept-Language")).isEqualTo("en");
    }

    @Test
    void theExistsWordingIsPinned() {
        assertThat(CasdoorUserClient.isAlreadyExists(CASDOOR_380_EXISTS)).isTrue();
        assertThat(CasdoorUserClient.isAlreadyExists("THE USER: X ALREADY EXISTS")).isTrue();
        assertThat(CasdoorUserClient.isAlreadyExists("does not exist")).isFalse();
        assertThat(CasdoorUserClient.isAlreadyExists(null)).isFalse();
    }

    @Test
    void mustChange_isTrueFromCasdoorsOwnFlag_evenWhenAUserClearedTheProperty() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"ok\",\"data\":{\"name\":\"newbie\",\"needUpdatePassword\":true,\"properties\":{}}}";
        assertThat(live(rec).mustChangePassword("newbie").block()).isTrue();
    }

    @Test
    void mustChange_isStillTrueFromTheLegacyProperty() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"ok\",\"data\":{\"name\":\"newbie\",\"properties\":{\"must_change_password\":\"1\"}}}";
        assertThat(live(rec).mustChangePassword("newbie").block()).isTrue();
    }

    @Test
    void mustChange_isFalseWithNeitherFlag() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"ok\",\"data\":{\"name\":\"newbie\",\"needUpdatePassword\":false,\"properties\":{}}}";
        assertThat(live(rec).mustChangePassword("newbie").block()).isFalse();
    }

    @Test
    void clear_dropsBothFlags_andWritesBothColumns() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"ok\",\"data\":{\"name\":\"newbie\",\"needUpdatePassword\":true,\"properties\":{\"must_change_password\":\"1\",\"keep\":\"x\"}}}";
        live(rec).clearMustChangePassword("newbie").block();
        ClientRequest write = rec.requests.stream().filter(r -> r.url().getPath().endsWith("/api/update-user")).findFirst().orElseThrow();
        assertThat(write.url().getQuery()).contains("columns=properties,need_update_password");
        String body = rec.bodies.get(rec.requests.indexOf(write));
        assertThat(body).contains("\"needUpdatePassword\":false").contains("\"keep\":\"x\"").doesNotContain("must_change_password");
    }

    // ── signInState (hugmesh-generator#1669): one read decides whether a way to sign in may be removed ──
    @Test
    void signInState_readsTheMaskedPasswordAndEachLinkField() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"ok\",\"data\":{\"name\":\"alice\",\"password\":\"***\","
                + "\"google\":\"g-1\",\"custom\":\"\"}}";
        CasdoorUserClient.SignInState st = live(rec).signInState("alice", List.of("google", "custom")).block();
        assertThat(st.passwordSet()).isTrue();
        assertThat(st.linked("google")).isTrue();
        assertThat(st.linked("custom")).isFalse();
        assertThat(rec.requests.get(0).url().getPath()).endsWith("/api/get-user");
        assertThat(rec.requests.get(0).url().getQuery()).contains("id=hugmesh/alice");
    }

    @Test
    void signInState_anEmptyPasswordIsNoPassword() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"ok\",\"data\":{\"name\":\"bob\",\"password\":\"\",\"google\":\"g-2\"}}";
        CasdoorUserClient.SignInState st = live(rec).signInState("bob", List.of("google", "custom")).block();
        assertThat(st.passwordSet()).isFalse();
        assertThat(st.linked("google")).isTrue();
        assertThat(st.linked("custom")).isFalse();
    }

    @Test
    void signInState_anUnknownAccountHasNoWayIn() {
        Recorder rec = new Recorder();
        rec.responseJson = "{\"status\":\"ok\",\"data\":null}";
        CasdoorUserClient.SignInState st = live(rec).signInState("nobody", List.of("google")).block();
        assertThat(st.passwordSet()).isFalse();
        assertThat(st.linked("google")).isFalse();
    }

    @Test
    void signInState_darkIsAnError_neverAGuess() {
        assertThatThrownBy(() -> new CasdoorUserClient(null, "hugmesh").signInState("alice", List.of("google")).block())
                .isInstanceOf(IllegalStateException.class);
    }
}

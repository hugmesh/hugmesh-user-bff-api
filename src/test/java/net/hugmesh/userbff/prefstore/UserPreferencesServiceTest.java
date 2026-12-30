package net.hugmesh.userbff.prefstore;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import reactor.core.publisher.Flux;
import net.hugmesh.userbff.media.MediaPoisoningProperties;
import net.hugmesh.userbff.support.TestDatabaseConfig;
import net.hugmesh.commons.web.ApiException;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * SERVICE-layer behaviour for {@link UserPreferencesService} over the real repository
 * slice — proves the defaults-merge resolution, the key/value validation, owner-AND-
 * domain isolation, and concurrent-upsert convergence. Delineated per the test
 * standard:
 *
 * <ul>
 *   <li><b>USER-SITUATIONAL</b> — a single user: an unset user inherits the server
 *       {@code MediaPoisoningProperties.defaultMode} for {@code media.poison.default}
 *       (an ENGINE token, translated to the user-facing {@link MediaPoisonMode}
 *       contract token); once set, the durable choice wins; an unknown key, an
 *       out-of-vocabulary value, OR a raw engine token on the wire is a clean 400;
 *       a blank owner is rejected.</li>
 *   <li><b>CROSS-USER</b> — owner A's get/put never sees or mutates owner B's durable
 *       value; a brand-X put cannot change a brand-Y value at the same owner+key;
 *       SUPERADMIN (null domain) resolves across brands.</li>
 *   <li><b>CONCURRENT</b> — concurrent puts of the same key by one owner converge to a
 *       single durable value (last-writer-wins, no duplicate, no lost-update crash).</li>
 *   <li><b>LEGACY</b> — a durable row still holding a pre-contract ENGINE token is
 *       canonicalised to the user-facing vocabulary on read.</li>
 * </ul>
 *
 * <p>NOTE: ONE shared H2 store across the class methods — each method uses a UNIQUE
 * owner id. The server default is pinned to the ENGINE token {@code nightshade} in this
 * test config so the "inherits server default" assertion is unambiguous (distinct from
 * the prod {@code glaze} default) AND proves the engine→user-facing translation
 * ({@code nightshade} resolves as {@code high}).
 */
@DataR2dbcTest(properties = "app.media.poisoning.default-mode=nightshade")
@Import({TestDatabaseConfig.class, UserPreferencesStoreRepository.class,
        UserPreferencesServiceTest.Cfg.class})
class UserPreferencesServiceTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Cfg {
        /** Bind the server media-poisoning policy from the environment (the test sets
         *  the distinct {@code nightshade} default-mode) so the assertion proves the
         *  service mirrors the ACTUAL bound MediaPoisoningProperties, not a hand-poked
         *  field. */
        @Bean MediaPoisoningProperties mediaPoisoningProperties(
                org.springframework.core.env.Environment env) {
            MediaPoisoningProperties p = new MediaPoisoningProperties();
            p.setEnabled(true);
            p.setDefaultMode(env.getProperty("app.media.poisoning.default-mode", "glaze"));
            return p;
        }
        @Bean UserPreferencesService userPreferencesService(UserPreferencesStoreRepository repo,
                                                            MediaPoisoningProperties props) {
            return new UserPreferencesService(repo, props);
        }
    }

    @Autowired UserPreferencesService service;
    @Autowired UserPreferencesStoreRepository repo;

    private static final String K = UserPreferencesService.MEDIA_POISON_DEFAULT;

    // ── USER-SITUATIONAL ──────────────────────────────────────────────────────
    @Nested
    class UserSituational {
        @Test
        void unsetUser_inheritsServerDefaultMode_translatedToContractToken() {
            Map<String, String> view = service.get("us-1", "brandx").block();
            // mirrors MediaPoisoningProperties (engine 'nightshade'), surfaced as the
            // user-facing contract token 'high'.
            assertThat(view).containsEntry(K, "high");
        }

        @Test
        void put_thenGet_durableChoiceWins() {
            Map<String, String> afterPut = service.put("us-2", K, "medium", "brandx").block();
            assertThat(afterPut).containsEntry(K, "medium");
            // a fresh resolve still reflects the durable override, not the server default.
            assertThat(service.get("us-2", "brandx").block()).containsEntry(K, "medium");
        }

        @Test
        void universalTheme_acceptsAnyCatalogueShapedIdAndNormalisesCase() {
            String key = UserPreferencesService.UNIVERSAL_THEME;
            assertThat(service.put("us-th1", key, " Pride-Flag-2 ", "brandx").block()).containsEntry(key, "pride-flag-2");
            assertThat(service.get("us-th1", "brandx").block()).containsEntry(key, "pride-flag-2");
        }

        @Test
        void universalTheme_emptyClearsThePick() {
            String key = UserPreferencesService.UNIVERSAL_THEME;
            service.put("us-th3", key, "pride", "brandx").block();
            assertThat(service.put("us-th3", key, "", "brandx").block()).containsEntry(key, "");
        }

        @Test
        void universalTheme_refusesAnythingThatIsNotAThemeId() {
            String key = UserPreferencesService.UNIVERSAL_THEME;
            for (String bad : new String[] {"-x", "a b", "a/../b", "<script>", "x".repeat(65)}) {
                assertThatThrownBy(() -> service.put("us-th2", key, bad, "brandx").block())
                        .withFailMessage("should refuse [%s]", bad).isNotNull();
            }
        }

        @Test
        void bothThemeKeysAreGovernedByThePolicy() {
            assertThat(UserPreferencesService.isThemeKey("appearance.theme")).isTrue();
            assertThat(UserPreferencesService.isThemeKey(" mastodon.appearance.theme ")).isTrue();
            // matrix-ui's own theme pick is held to the same domain policy (hugmesh-generator#1582).
            assertThat(UserPreferencesService.isThemeKey("matrix.appearance.theme")).isTrue();
            assertThat(UserPreferencesService.isThemeKey("mastodon.appearance.accent")).isFalse();
            assertThat(UserPreferencesService.isThemeKey(null)).isFalse();
        }

        @Test
        void put_normalisesCaseToCanonicalMode() {
            assertThat(service.put("us-3", K, "HIGH", "brandx").block()).containsEntry(K, "high");
        }

        @Test
        void put_unknownKey_isBadRequest() {
            assertThatThrownBy(() -> service.put("us-4", "totally.unknown", "x", "brandx").block())
                    .isInstanceOf(ApiException.class)
                    .extracting(e -> ((ApiException) e).status().value()).isEqualTo(400);
        }

        @Test
        void put_invalidPoisonMode_isBadRequest_andNamesTheVocabulary() {
            assertThatThrownBy(() -> service.put("us-5", K, "rainbow", "brandx").block())
                    .isInstanceOf(ApiException.class)
                    .hasMessageContaining("off|low|medium|high")
                    .extracting(e -> ((ApiException) e).status().value()).isEqualTo(400);
        }

        @Test
        void put_rawEngineToken_isRejected_theWireVocabularyIsUserFacingOnly() {
            // STRICT contract: the engine tokens are pipeline-internal — a client
            // writing 'glaze'/'nightshade'/'light'/'none' gets the same clean 400 as
            // any other out-of-vocabulary value, and nothing is stored.
            for (String engineToken : new String[]{"glaze", "nightshade", "light", "none"}) {
                assertThatThrownBy(() -> service.put("us-7", K, engineToken, "brandx").block())
                        .as("engine token '%s' must be rejected on the wire", engineToken)
                        .isInstanceOf(ApiException.class)
                        .extracting(e -> ((ApiException) e).status().value()).isEqualTo(400);
            }
            // value oracle: nothing was stored — the resolved view is still the default.
            assertThat(service.get("us-7", "brandx").block()).containsEntry(K, "high");
        }

        @Test
        void blankOwner_isUnauthorized() {
            assertThatThrownBy(() -> service.get("  ", "brandx").block())
                    .isInstanceOf(ApiException.class)
                    .extracting(e -> ((ApiException) e).status().value()).isEqualTo(401);
        }

        @Test
        void put_offOptOut_isAllowedAndDurable() {
            assertThat(service.put("us-6", K, "off", "brandx").block()).containsEntry(K, "off");
        }
    }

    // ── CROSS-USER ────────────────────────────────────────────────────────────
    @Nested
    class CrossUser {
        @Test
        void ownerIsolation_putByADoesNotAffectB() {
            service.put("cu-a", K, "medium", "brandx").block();
            // owner B never set it ⇒ still the server default, untouched by A's put.
            assertThat(service.get("cu-b", "brandx").block()).containsEntry(K, "high");
        }

        @Test
        void brandIsolation_putInBrandXDoesNotChangeBrandY() {
            service.put("cu-x", K, "medium", "brandx").block();
            service.put("cu-x", K, "low", "brandy").block();
            assertThat(service.get("cu-x", "brandx").block()).containsEntry(K, "medium");
            assertThat(service.get("cu-x", "brandy").block()).containsEntry(K, "low");
        }

        @Test
        void superadminBypass_resolvesAcrossBrands() {
            service.put("cu-sa", K, "medium", "brandx").block();
            // null domain = SUPERADMIN bypass: the brandx durable value is visible.
            assertThat(service.get("cu-sa", null).block()).containsEntry(K, "medium");
        }
    }

    // ── CONCURRENT ────────────────────────────────────────────────────────────
    @Nested
    class Concurrent {
        @Test
        void concurrentPutsSameKey_convergeToSingleDurableValue() {
            Flux.range(0, 30)
                    .flatMap(i -> service.put("conc-1", K, i % 2 == 0 ? "medium" : "low", "brandx"))
                    .blockLast(Duration.ofSeconds(30));

            Map<String, String> view = service.get("conc-1", "brandx").block();
            // exactly one durable value survives (last-writer-wins); no duplicate/crash.
            assertThat(view.get(K)).isIn("medium", "low");
        }
    }

    // ── LEGACY (pre-contract engine tokens in durable rows) ───────────────────
    @Nested
    class LegacyEngineTokenRows {
        @Test
        void storedEngineToken_isCanonicalisedOnRead() {
            // Simulate a pre-contract durable row (written before the user-facing
            // vocabulary landed) via the repository — the validated write path can no
            // longer produce one.
            repo.upsert("lg-1", K, "glaze", "brandx").block();
            assertThat(service.get("lg-1", "brandx").block()).containsEntry(K, "medium");

            repo.upsert("lg-2", K, "none", "brandx").block();
            assertThat(service.get("lg-2", "brandx").block()).containsEntry(K, "off");

            repo.upsert("lg-3", K, "light", "brandx").block();
            assertThat(service.get("lg-3", "brandx").block()).containsEntry(K, "low");
        }

        @Test
        void storedGarbage_fallsBackToMedium_neverLeaksOutOfVocabulary() {
            repo.upsert("lg-4", K, "definitely-not-a-mode", "brandx").block();
            assertThat(service.get("lg-4", "brandx").block()).containsEntry(K, "medium");
        }
    }

    // ── APPEARANCE (mastodon-ui PreferencesService) ─────────────────────────────
    @Nested
    class Appearance {
        @Test
        void unsetUser_appearanceKeyIsAbsent_noServerOpinion() {
            // unlike media.poison.default, appearance keys have NO server default —
            // absence is itself the honest signal that the user hasn't customised it.
            Map<String, String> view = service.get("ap-1", "brandx").block();
            assertThat(view).doesNotContainKey(UserPreferencesService.APPEARANCE_THEME);
        }

        @Test
        void put_thenGet_appearanceChoiceIsDurable() {
            Map<String, String> after = service.put(
                    "ap-2", UserPreferencesService.APPEARANCE_THEME, "pastel-sky", "brandx").block();
            assertThat(after).containsEntry(UserPreferencesService.APPEARANCE_THEME, "pastel-sky");
            assertThat(service.get("ap-2", "brandx").block())
                    .containsEntry(UserPreferencesService.APPEARANCE_THEME, "pastel-sky");
        }

        @Test
        void put_booleanAppearanceKey_normalisesCase() {
            Map<String, String> after = service.put(
                    "ap-3", UserPreferencesService.APPEARANCE_HIGH_CONTRAST, "TRUE", "brandx").block();
            assertThat(after).containsEntry(UserPreferencesService.APPEARANCE_HIGH_CONTRAST, "true");
        }

        @Test
        void put_invalidAppearanceEnumValue_isBadRequest() {
            assertThatThrownBy(() -> service.put(
                    "ap-4", UserPreferencesService.APPEARANCE_LAYOUT, "triple-column", "brandx").block())
                    .isInstanceOf(ApiException.class)
                    .extracting(e -> ((ApiException) e).status().value()).isEqualTo(400);
        }

        @Test
        void put_invalidBooleanAppearanceValue_isBadRequest() {
            assertThatThrownBy(() -> service.put(
                    "ap-5", UserPreferencesService.APPEARANCE_REDUCED_MOTION, "maybe", "brandx").block())
                    .isInstanceOf(ApiException.class)
                    .extracting(e -> ((ApiException) e).status().value()).isEqualTo(400);
        }

        @Test
        void put_allAppearanceKeys_areAccepted() {
            Map<String, String> valid = Map.of(
                    UserPreferencesService.APPEARANCE_THEME, "mono",
                    UserPreferencesService.APPEARANCE_ACCENT, "peach",
                    UserPreferencesService.APPEARANCE_APPEARANCE, "light",
                    UserPreferencesService.APPEARANCE_LAYOUT, "multi",
                    UserPreferencesService.APPEARANCE_DENSITY, "compact",
                    UserPreferencesService.APPEARANCE_MEDIA_CORNERS, "square",
                    UserPreferencesService.APPEARANCE_FONT, "dyslexic",
                    UserPreferencesService.APPEARANCE_TEXT_SIZE, "xl",
                    UserPreferencesService.APPEARANCE_HIGH_CONTRAST, "true",
                    UserPreferencesService.APPEARANCE_REDUCED_MOTION, "false");
            Map<String, String> resolved = Map.of();
            for (var entry : valid.entrySet()) {
                resolved = service.put("ap-6", entry.getKey(), entry.getValue(), "brandx").block();
            }
            for (var entry : valid.entrySet()) {
                assertThat(resolved).containsEntry(entry.getKey(), entry.getValue());
            }
        }

        @Test
        void ownerIsolation_appearanceChoiceByADoesNotAffectB() {
            service.put("ap-a", UserPreferencesService.APPEARANCE_THEME, "mono", "brandx").block();
            Map<String, String> viewB = service.get("ap-b", "brandx").block();
            assertThat(viewB).doesNotContainKey(UserPreferencesService.APPEARANCE_THEME);
        }
    }

    // ── CHAT GROUP (mastodon-ui panel's Chat section, hugmesh-generator#1582) ───
    @Nested
    class ChatGroup {
        @Test
        void put_everyChatKeyTheMastodonPanelWrites_isAcceptedAndDurable() {
            // The exact keys and values mastodon-ui's PreferencesService sends
            // (durableKeyFor(...) over CHAT_FIELDS). Before #1582 each one was refused.
            Map<String, String> valid = Map.of(
                    "mastodon.appearance.chat.bubbleShape", "sharp",
                    "mastodon.appearance.chat.accentMine", "#ff00aa",
                    "mastodon.appearance.chat.accentTheirs", "",
                    "mastodon.appearance.chat.font", "rounded",
                    "mastodon.appearance.chat.density", "compact",
                    "mastodon.appearance.chat.background", "lined",
                    "mastodon.appearance.chat.vnDialogSkin", "glass",
                    "mastodon.appearance.chat.vnScene", "vn_scene_night_city",
                    "mastodon.appearance.chat.vnProps", "vn_prop_lamp,vn_prop_cat_cushion");
            Map<String, String> resolved = Map.of();
            for (var entry : valid.entrySet()) {
                resolved = service.put("ch-1", entry.getKey(), entry.getValue(), "brandx").block();
            }
            for (var entry : valid.entrySet()) {
                assertThat(resolved).containsEntry(entry.getKey(), entry.getValue());
            }
            assertThat(service.get("ch-1", "brandx").block()).containsAllEntriesOf(valid);
        }

        @Test
        void put_chatAccent_isLowercased_andOnlyStrictHexOrEmptyIsAccepted() {
            String key = UserPreferencesService.CHAT_ACCENT_MINE;
            assertThat(service.put("ch-2", key, "#ABCDEF", "brandx").block()).containsEntry(key, "#abcdef");
            for (String bad : new String[] {"red", "#abc", "#abcdefff", "#abcdef;background:url(x)", "abcdef"}) {
                assertThatThrownBy(() -> service.put("ch-2", key, bad, "brandx").block())
                        .withFailMessage("should refuse [%s]", bad)
                        .isInstanceOf(ApiException.class)
                        .extracting(e -> ((ApiException) e).status().value()).isEqualTo(400);
            }
            assertThat(service.get("ch-2", "brandx").block()).containsEntry(key, "#abcdef");
        }

        @Test
        void put_chatEnumOutsideThePanelsVocabulary_isBadRequest() {
            assertThatThrownBy(() -> service.put(
                    "ch-3", UserPreferencesService.CHAT_BACKGROUND, "grid", "brandx").block())
                    .isInstanceOf(ApiException.class)
                    .hasMessageContaining("dots|lined|none|stars");
            assertThatThrownBy(() -> service.put(
                    "ch-3", UserPreferencesService.CHAT_BUBBLE_SHAPE, "SHARP", "brandx").block())
                    .isInstanceOf(ApiException.class);
        }

        @Test
        void put_vnSceneAndProps_refuseMarkupAndOverLongValues() {
            assertThatThrownBy(() -> service.put(
                    "ch-4", UserPreferencesService.CHAT_VN_SCENE, "x".repeat(129), "brandx").block())
                    .isInstanceOf(ApiException.class);
            assertThatThrownBy(() -> service.put(
                    "ch-4", UserPreferencesService.CHAT_VN_SCENE, "<img src=x>", "brandx").block())
                    .isInstanceOf(ApiException.class);
            assertThatThrownBy(() -> service.put(
                    "ch-4", UserPreferencesService.CHAT_VN_PROPS, "a,,b", "brandx").block())
                    .isInstanceOf(ApiException.class);
            String longList = String.join(",", java.util.Collections.nCopies(40, "p".repeat(60)));
            assertThatThrownBy(() -> service.put(
                    "ch-4", UserPreferencesService.CHAT_VN_PROPS, longList, "brandx").block())
                    .isInstanceOf(ApiException.class);
            // '' = no props on stage, a real choice.
            assertThat(service.put("ch-4", UserPreferencesService.CHAT_VN_PROPS, "", "brandx").block())
                    .containsEntry(UserPreferencesService.CHAT_VN_PROPS, "");
        }

        @Test
        void hugNeonTheme_theNameThePanelSends_isAccepted_andTheOldNameStillIs() {
            String key = UserPreferencesService.APPEARANCE_THEME;
            assertThat(service.put("ch-5", key, "hug-neon", "brandx").block()).containsEntry(key, "hug-neon");
            assertThat(service.put("ch-6", key, "snap-neon", "brandx").block()).containsEntry(key, "snap-neon");
        }
    }

    // ── MATRIX LOOK (matrix-ui's port of the Mastodon panel, hugmesh-generator#1582) ──
    @Nested
    class MatrixLook {
        @Test
        void put_everyMatrixKey_isAcceptedAndDurable_andKeptApartFromMastodon() {
            Map<String, String> valid = Map.of(
                    UserPreferencesService.MATRIX_THEME, "pastel-mint",
                    UserPreferencesService.MATRIX_ACCENT, "lavender",
                    UserPreferencesService.MATRIX_APPEARANCE, "auto",
                    UserPreferencesService.MATRIX_DENSITY, "compact",
                    UserPreferencesService.MATRIX_FONT, "dyslexic",
                    UserPreferencesService.MATRIX_TEXT_SIZE, "lg",
                    UserPreferencesService.MATRIX_HIGH_CONTRAST, "true",
                    UserPreferencesService.MATRIX_REDUCED_MOTION, "false");
            for (var entry : valid.entrySet()) {
                service.put("mx-1", entry.getKey(), entry.getValue(), "brandx").block();
            }
            Map<String, String> view = service.get("mx-1", "brandx").block();
            assertThat(view).containsAllEntriesOf(valid);
            assertThat(view).as("a Matrix pick sets no Mastodon key").doesNotContainKey(UserPreferencesService.APPEARANCE_THEME);
        }

        @Test
        void put_matrixValueOutsideTheVocabulary_isBadRequest_namingTheMatrixKey() {
            assertThatThrownBy(() -> service.put(
                    "mx-2", UserPreferencesService.MATRIX_TEXT_SIZE, "huge", "brandx").block())
                    .isInstanceOf(ApiException.class)
                    .hasMessageContaining("matrix.appearance.textSize")
                    .extracting(e -> ((ApiException) e).status().value()).isEqualTo(400);
        }

        @Test
        void matrixHasNoLayoutOrMediaCornersKey() {
            for (String key : new String[] {"matrix.appearance.layout", "matrix.appearance.mediaCorners"}) {
                assertThatThrownBy(() -> service.put("mx-3", key, "multi", "brandx").block())
                        .isInstanceOf(ApiException.class);
            }
        }
    }
}

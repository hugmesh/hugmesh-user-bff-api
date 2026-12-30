package net.hugmesh.userbff.card;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The colours of the themes a member can give their card page: the Studio's theme presets (the same ids the
 * domain theme editor and the member's own theme picker use), as {@code id -> [primary, secondary]}. Only
 * strict #rrggbb values are ever written into the page. An id nobody knows, or none, gives the default look.
 */
final class CardThemes {

    /** What a card looks like with no choice: the HugMesh purple and pink. */
    static final Look DEFAULT = new Look("#7c4dff", "#e040fb", false);

    private static final Pattern HEX = Pattern.compile("^#[0-9a-fA-F]{6}$");
    private static final Map<String, String[]> COLOURS = load();

    private CardThemes() {
    }

    /** The accent pair of a theme, and whether it is a light theme (page background light, not dark). */
    record Look(String primary, String secondary, boolean light) {
    }

    static Look of(String themeId) {
        if (themeId == null || themeId.isBlank()) {
            return DEFAULT;
        }
        String id = themeId.trim().toLowerCase(java.util.Locale.ROOT);
        String[] c = COLOURS.get(id);
        if (c == null || c.length < 2 || !HEX.matcher(c[0]).matches() || !HEX.matcher(c[1]).matches()) {
            return DEFAULT;
        }
        return new Look(c[0], c[1], "light".equals(id));
    }

    private static Map<String, String[]> load() {
        try (InputStream in = CardThemes.class.getResourceAsStream("/card/card-themes.json")) {
            if (in == null) {
                return Map.of();
            }
            return new ObjectMapper().readValue(in, new TypeReference<Map<String, String[]>>() { });
        } catch (IOException e) {
            return Map.of();
        }
    }
}

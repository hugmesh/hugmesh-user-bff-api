package net.hugmesh.userbff.config;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import net.hugmesh.commons.security.DomainRegistry;

/**
 * Refuses to arm the cut-over re-stamp when the DATA shows this is not a first single-brand
 * cut-over: a row already sits in a domain other than {@code default} and the target.
 * That is the shape left by narrowing app.tenancy.issuers from several pairs to one, where
 * the {@code default} rows may be SUPERADMIN writes rather than legacy rows. Ported from
 * hugmesh-wiki-bff-api's {@code RestampDataGuard} (issue #22 there).
 *
 * <p>No database URL, or a database that cannot be reached, allows: the changeset then
 * runs or fails on its own terms. An error while inspecting a reachable database refuses.
 */
final class RestampDataGuard {

    static final String RESTAMP_CHANGESET_ID = "024-restamp-default-domain-to-brand";

    /** Every table the re-stamp moves; kept in step with 024-restamp-default-domain.xml. */
    static final List<String> TABLES = List.of(
            "user_profile",
            "user_preference",
            "user_block",
            "self_silence",
            "media_poison_decision",
            "connected_client_audit",
            "user_preferences_store",
            "notification_preference",
            "user_notifications",
            "vn_character_part",
            "vn_sticker_pack",
            "mesh_device");

    record Verdict(boolean refuse, String reason) {
        static Verdict allow() {
            return new Verdict(false, null);
        }

        static Verdict refuse(final String reason) {
            return new Verdict(true, reason);
        }
    }

    private RestampDataGuard() {
    }

    static Verdict check(final String url, final String user, final String password,
            final String target) {
        if (url == null || url.isBlank()) {
            return Verdict.allow();
        }
        Properties props = new Properties();
        if (user != null) {
            props.setProperty("user", user);
        }
        if (password != null) {
            props.setProperty("password", password);
        }
        props.setProperty("loginTimeout", "10");
        Connection conn;
        try {
            conn = DriverManager.getConnection(url, props);
        } catch (SQLException e) {
            return Verdict.allow();
        }
        try (Connection c = conn) {
            if (alreadyExecuted(c)) {
                return Verdict.allow();
            }
            List<String> foreign = foreignDomains(c, target);
            if (foreign.isEmpty()) {
                return Verdict.allow();
            }
            return Verdict.refuse("the database already holds rows in a domain other than '"
                    + DomainRegistry.DEFAULT_DOMAIN + "' and '" + target + "' " + foreign
                    + ", so this is not a first single-brand cut-over; its '"
                    + DomainRegistry.DEFAULT_DOMAIN + "' rows may be SUPERADMIN writes. Run the"
                    + " pre-flight in 024-restamp-default-domain.xml and supply"
                    + " user.restamp.target.domain explicitly if the cut-over is intended");
        } catch (SQLException e) {
            return Verdict.refuse("the database could not be inspected to confirm the re-stamp"
                    + " is safe (" + e.getMessage() + "), so it fails closed");
        }
    }

    private static List<String> foreignDomains(final Connection c, final String target)
            throws SQLException {
        List<String> foreign = new ArrayList<>();
        for (String table : TABLES) {
            if (!exists(c, table)) {
                continue;
            }
            try (PreparedStatement ps = c.prepareStatement(probe(table))) {
                ps.setString(1, DomainRegistry.DEFAULT_DOMAIN);
                ps.setString(2, target);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        foreign.add(table + ":" + rs.getString(1));
                    }
                }
            }
        }
        return foreign;
    }

    /** One constant probe per table, so no SQL is ever built from a value. */
    private static String probe(final String table) {
        return switch (table) {
            case "user_profile" ->
                "SELECT DISTINCT domain FROM user_profile WHERE domain <> ? AND domain <> ?";
            case "user_preference" ->
                "SELECT DISTINCT domain FROM user_preference WHERE domain <> ? AND domain <> ?";
            case "user_block" ->
                "SELECT DISTINCT domain FROM user_block WHERE domain <> ? AND domain <> ?";
            case "self_silence" ->
                "SELECT DISTINCT domain FROM self_silence WHERE domain <> ? AND domain <> ?";
            case "media_poison_decision" ->
                "SELECT DISTINCT domain FROM media_poison_decision WHERE domain <> ? AND domain <> ?";
            case "connected_client_audit" ->
                "SELECT DISTINCT domain FROM connected_client_audit WHERE domain <> ? AND domain <> ?";
            case "user_preferences_store" ->
                "SELECT DISTINCT domain FROM user_preferences_store WHERE domain <> ? AND domain <> ?";
            case "notification_preference" ->
                "SELECT DISTINCT domain FROM notification_preference WHERE domain <> ? AND domain <> ?";
            case "user_notifications" ->
                "SELECT DISTINCT domain FROM user_notifications WHERE domain <> ? AND domain <> ?";
            case "vn_character_part" ->
                "SELECT DISTINCT domain FROM vn_character_part WHERE domain <> ? AND domain <> ?";
            case "vn_sticker_pack" ->
                "SELECT DISTINCT domain FROM vn_sticker_pack WHERE domain <> ? AND domain <> ?";
            case "mesh_device" ->
                "SELECT DISTINCT domain FROM mesh_device WHERE domain <> ? AND domain <> ?";
            default -> throw new IllegalArgumentException(table);
        };
    }

    private static boolean exists(final Connection c, final String table) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT to_regclass(?) IS NOT NULL")) {
            ps.setString(1, table);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getBoolean(1);
            }
        }
    }

    private static boolean alreadyExecuted(final Connection c) throws SQLException {
        if (!exists(c, "databasechangelog")) {
            return false;
        }
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT count(*) FROM databasechangelog WHERE id = ?")) {
            ps.setString(1, RESTAMP_CHANGESET_ID);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }
}

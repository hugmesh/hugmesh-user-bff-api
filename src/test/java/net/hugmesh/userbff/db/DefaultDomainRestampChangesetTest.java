package net.hugmesh.userbff.db;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.database.Database;
import liquibase.database.DatabaseFactory;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;
import net.hugmesh.commons.testsupport.PostgresTestSupport;
import org.junit.jupiter.api.Test;

/**
 * Drives {@code 024-restamp-default-domain.xml} itself over a real Postgres
 * (hugmesh-generator#344). A slice test applies the changelog to an empty database, the
 * one state where a re-stamp has nothing to move, so every case here migrates, seeds rows
 * at {@code default} and at another brand, and then runs the changelog again.
 *
 * <p>Rows are seeded generically from {@code information_schema}: every NOT NULL column
 * without a default gets a value of its type. {@link #OVERRIDES} fills the columns whose
 * CHECK constraints or foreign keys need a specific value, and {@link #PRELUDE} creates
 * any parent rows those keys point at.
 */
class DefaultDomainRestampChangesetTest extends PostgresTestSupport {

    private static final String MASTER = "db/changelog/db.changelog-master.xml";
    private static final String TAG = "pre-default-domain-restamp";
    private static final String RESTAMP_ID = "024-restamp-default-domain-to-brand";
    private static final String PARAM = "user.restamp.target.domain";
    private static final String BRAND = "brand-a";
    private static final String OTHER = "brandb";

    /** Every table the changeset moves, in changeset order. */
    private static final List<String> TABLES = List.of(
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

    /**
     * Tables whose {@code domain} column defaults to 'default' but that the re-stamp
     * deliberately leaves alone, each with its reason in the changeset header.
     */
    private static final List<String> EXEMPT = List.of();

    /** "table.column" to a SQL expression; {@code %d} is a per-row sequence number. */
    private static final Map<String, String> OVERRIDES = Map.ofEntries(
            Map.entry("mesh_device.node_id", "'!%08x'"));

    /** Statements run once per database, after the schema exists and before seeding. */
    private static final List<String> PRELUDE = List.of();

    private static final AtomicInteger DB_SEQ = new AtomicInteger();
    private static final AtomicInteger ROW_SEQ = new AtomicInteger();
    /** Rows already at 'default' after migrating (seed changesets), per database and table. */
    private static final Map<String, Integer> BASELINE = new ConcurrentHashMap<>();
    private static final String RUN = Long.toString(System.nanoTime() % 1_000_000_000L, 36);

    private static String freshDatabase() throws Exception {
        String name = "restamp_" + RUN + "_" + DB_SEQ.incrementAndGet();
        String admin = "jdbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getFirstMappedPort()
                + "/" + POSTGRES.getDatabaseName();
        try (Connection c = DriverManager.getConnection(admin, POSTGRES.getUsername(), POSTGRES.getPassword());
             Statement s = c.createStatement()) {
            s.executeUpdate("CREATE DATABASE \"" + name + "\"");
        }
        return "jdbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getFirstMappedPort() + "/" + name;
    }

    private static Connection open(final String url) throws Exception {
        return DriverManager.getConnection(url, POSTGRES.getUsername(), POSTGRES.getPassword());
    }

    private static Liquibase liquibase(final Connection c, final String target) throws Exception {
        Database db = DatabaseFactory.getInstance().findCorrectDatabaseImplementation(new JdbcConnection(c));
        Liquibase lb = new Liquibase(MASTER, new ClassLoaderResourceAccessor(), db);
        lb.setChangeLogParameter("json.type", "jsonb");
        if (target != null) {
            lb.setChangeLogParameter(PARAM, target);
        }
        return lb;
    }

    private static void migrate(final String url, final String target) throws Exception {
        try (Connection c = open(url); Liquibase lb = liquibase(c, target)) {
            lb.update(new Contexts(), new LabelExpression());
        }
    }

    private static void rollbackOne(final String url, final String target) throws Exception {
        try (Connection c = open(url); Liquibase lb = liquibase(c, target)) {
            lb.rollback(1, null, new Contexts(), new LabelExpression());
        }
    }

    private static void rollbackToTag(final String url, final String target) throws Exception {
        try (Connection c = open(url); Liquibase lb = liquibase(c, target)) {
            lb.rollback(TAG, new Contexts(), new LabelExpression());
        }
    }

    private static void exec(final String url, final String sql) throws Exception {
        try (Connection c = open(url); Statement s = c.createStatement()) {
            s.execute(sql);
        }
    }

    /** One row in {@code table} at {@code domain}, every required column filled by type. */
    private static void seedRow(final Connection c, final String table, final String domain)
            throws Exception {
        int seq = ROW_SEQ.incrementAndGet();
        Map<String, String> allowed = checkLiterals(c, table);
        List<String> cols = new ArrayList<>();
        List<String> vals = new ArrayList<>();
        cols.add("domain");
        vals.add("'" + domain + "'");
        try (Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("SELECT column_name, data_type, udt_name,"
                     + " character_maximum_length, is_nullable, column_default, is_identity"
                     + " FROM information_schema.columns WHERE table_schema = current_schema()"
                     + " AND table_name = '" + table + "' ORDER BY ordinal_position")) {
            while (rs.next()) {
                String col = rs.getString(1);
                if ("domain".equals(col)) {
                    continue;
                }
                String override = OVERRIDES.get(table + "." + col);
                boolean required = "NO".equals(rs.getString(5)) && rs.getString(6) == null
                        && !"YES".equals(rs.getString(7));
                if (override == null && !required) {
                    continue;
                }
                cols.add("\"" + col + "\"");
                if (override != null) {
                    vals.add(String.format(override, seq));
                } else if (allowed.containsKey(col)) {
                    vals.add("'" + allowed.get(col) + "'");
                } else {
                    vals.add(valueFor(rs.getString(2), rs.getString(3), rs.getObject(4), seq));
                }
            }
        }
        try (Statement s = c.createStatement()) {
            s.executeUpdate("INSERT INTO " + table + " (" + String.join(", ", cols)
                    + ") VALUES (" + String.join(", ", vals) + ")");
        }
    }

    private static final Pattern ANY_LITERAL = Pattern.compile(
            "\\(?\\(?\"?(\\w+)\"?\\)?(?:::[a-z ]+)?\\)? = ANY \\(\\(?ARRAY\\['([^']*)'");
    private static final Pattern EQ_LITERAL = Pattern.compile(
            "\\(\\(?\"?(\\w+)\"?\\)?(?:::[a-z ]+)? = '([^']*)'");

    /** For each column a CHECK limits to a list of literals, the first literal. */
    private static Map<String, String> checkLiterals(final Connection c, final String table)
            throws Exception {
        Map<String, String> out = new TreeMap<>();
        try (Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("SELECT pg_get_constraintdef(oid) FROM pg_constraint"
                     + " WHERE conrelid = '" + table + "'::regclass AND contype = 'c'")) {
            while (rs.next()) {
                String def = rs.getString(1);
                for (Pattern p : List.of(ANY_LITERAL, EQ_LITERAL)) {
                    Matcher m = p.matcher(def);
                    while (m.find()) {
                        out.putIfAbsent(m.group(1), m.group(2));
                    }
                }
            }
        }
        return out;
    }

    private static String valueFor(final String dataType, final String udt, final Object maxLen,
            final int seq) {
        if ("ARRAY".equals(dataType)) {
            return "'{}'";
        }
        switch (udt) {
            case "int2", "int4", "int8", "numeric", "float4", "float8":
                return Integer.toString(seq);
            case "bool":
                return "false";
            case "uuid":
                return "gen_random_uuid()";
            case "timestamp", "timestamptz", "date", "time", "timetz":
                return "now()";
            case "json", "jsonb":
                return "'{}'";
            case "bytea":
                return "'\\x00'::bytea";
            case "inet":
                return "'10.0.0." + (seq % 250 + 1) + "'";
            default:
                String text = "r" + seq;
                if (maxLen instanceof Number n && text.length() > n.intValue()) {
                    text = text.substring(text.length() - n.intValue());
                }
                return "'" + text + "'";
        }
    }

    /** Migrate un-armed, then seed two rows per table at 'default' and one at OTHER. */
    private static String migratedAndSeeded() throws Exception {
        String url = freshDatabase();
        migrate(url, null);
        try (Connection c = open(url); Statement s = c.createStatement()) {
            for (String sql : PRELUDE) {
                s.execute(sql);
            }
            for (String table : TABLES) {
                BASELINE.put(url + "|" + table, domains(url, table).getOrDefault("default", 0));
                seedRow(c, table, "default");
                seedRow(c, table, "default");
                seedRow(c, table, OTHER);
            }
        }
        return url;
    }

    private static Map<String, Integer> domains(final String url, final String table) throws Exception {
        Map<String, Integer> out = new TreeMap<>();
        try (Connection c = open(url); Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("SELECT domain, count(*) FROM " + table + " GROUP BY domain")) {
            while (rs.next()) {
                out.put(rs.getString(1), rs.getInt(2));
            }
        }
        return out;
    }

    private static int count(final String url, final String sql) throws Exception {
        try (Connection c = open(url); Statement s = c.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static boolean restampRan(final String url) throws Exception {
        return count(url, "SELECT count(*) FROM databasechangelog WHERE id = '" + RESTAMP_ID + "'") > 0;
    }

    private static boolean tagLaid(final String url) throws Exception {
        return count(url, "SELECT count(*) FROM databasechangelog WHERE tag = '" + TAG + "'") > 0;
    }

    /** Every seeded 'default' row, and every row the changelog itself seeded, is at legacyDomain. */
    private static void assertAllAt(final String url, final String legacyDomain) throws Exception {
        for (String table : TABLES) {
            int expected = 2 + BASELINE.getOrDefault(url + "|" + table, 0);
            assertThat(domains(url, table)).as(table).isEqualTo(Map.of(legacyDomain, expected, OTHER, 1));
        }
    }

    @Test
    void theChangesetNamesEveryTableWhoseDomainDefaultsToDefault() throws Exception {
        String url = freshDatabase();
        migrate(url, null);
        TreeSet<String> found = new TreeSet<>();
        try (Connection c = open(url); Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("SELECT table_name FROM information_schema.columns"
                     + " WHERE table_schema = current_schema() AND column_name = 'domain'"
                     + " AND column_default LIKE '''default''%'")) {
            while (rs.next()) {
                found.add(rs.getString(1));
            }
        }
        found.removeAll(EXEMPT);
        assertThat(found)
                .as("a table whose domain defaults to 'default' and is not re-stamped strands its"
                        + " rows at the cut-over; a table added after 024 needs its own re-stamp"
                        + " changeset, or an entry in EXEMPT with the reason")
                .isEqualTo(new TreeSet<>(TABLES));
    }

    @Test
    void unarmedLeavesEveryRowAndTheChangesetPending() throws Exception {
        String url = migratedAndSeeded();
        migrate(url, null);
        assertAllAt(url, "default");
        assertThat(restampRan(url)).isFalse();
        assertThat(tagLaid(url)).isFalse();
    }

    @Test
    void armedMovesEveryDefaultRowAndLeavesOtherBrandsAlone() throws Exception {
        String url = migratedAndSeeded();
        migrate(url, BRAND);
        assertAllAt(url, BRAND);
        assertThat(restampRan(url)).isTrue();
        assertThat(tagLaid(url)).isTrue();
    }

    @Test
    void aSecondArmedBootIsANoOp() throws Exception {
        String url = migratedAndSeeded();
        migrate(url, BRAND);
        try (Connection c = open(url)) {
            seedRow(c, TABLES.get(0), "default");
        }
        migrate(url, BRAND);
        assertThat(domains(url, TABLES.get(0))).containsEntry("default", 1);
    }

    @Test
    void aRenamedBrandAfterTheCutOverRefusesToBoot() throws Exception {
        String url = migratedAndSeeded();
        migrate(url, BRAND);
        assertThatThrownBy(() -> migrate(url, "globex")).hasStackTraceContaining("check sum");
        assertAllAt(url, BRAND);
    }

    @Test
    void rollbackCountOneReturnsTheRows() throws Exception {
        String url = migratedAndSeeded();
        migrate(url, BRAND);
        rollbackOne(url, BRAND);
        assertAllAt(url, "default");
        assertThat(restampRan(url)).isFalse();
    }

    @Test
    void rollbackToTagReturnsTheRows() throws Exception {
        String url = migratedAndSeeded();
        migrate(url, BRAND);
        rollbackToTag(url, BRAND);
        assertAllAt(url, "default");
    }

    @Test
    void aFailureOnTheLastTableLeavesEveryTableUntouched() throws Exception {
        String url = migratedAndSeeded();
        String last = TABLES.get(TABLES.size() - 1);
        exec(url, "CREATE FUNCTION restamp_boom() RETURNS trigger LANGUAGE plpgsql AS"
                + " $$BEGIN RAISE EXCEPTION 'boom'; END$$");
        exec(url, "CREATE TRIGGER restamp_boom BEFORE UPDATE ON " + last
                + " FOR EACH ROW EXECUTE FUNCTION restamp_boom()");
        assertThatThrownBy(() -> migrate(url, BRAND)).hasStackTraceContaining("boom");
        assertAllAt(url, "default");
        assertThat(restampRan(url)).isFalse();
    }

    @Test
    void aTargetOutsideTheColumnAlphabetFailsClosed() throws Exception {
        for (String bad : List.of("Brand-A", "default", "x'; DROP TABLE " + TABLES.get(0) + "; --")) {
            String url = migratedAndSeeded();
            migrate(url, bad);
            assertAllAt(url, "default");
            assertThat(restampRan(url)).as(bad).isFalse();
        }
    }

    @Test
    void theDataGuardRefusesWhenRowsSitInAThirdDomain() throws Exception {
        String url = migratedAndSeeded();
        var verdict = net.hugmesh.userbff.config.RestampDataGuardAccess.check(
                url, POSTGRES.getUsername(), POSTGRES.getPassword(), BRAND);
        assertThat(verdict).as("rows at '" + OTHER + "' are a third domain").isTrue();
        String clean = freshDatabase();
        migrate(clean, null);
        assertThat(net.hugmesh.userbff.config.RestampDataGuardAccess.check(
                clean, POSTGRES.getUsername(), POSTGRES.getPassword(), BRAND)).isFalse();
    }
}

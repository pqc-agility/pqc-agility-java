// Key rotation: move a column's values from key version 1 to version 2, with a second person's
// approval, checks before cut-over, and version 1 disabled at the end.
//
// 1. The provisioning service adds version 2. New values are protected under it at once;
//    version 1 moves to verify-and-decrypt only, so existing values still open.
// 2. A rotation job is planned, approved by a second person (nobody approves their own job),
//    and started.
// 3. A worker re-protects the existing values under version 2, in batches. Here the rows are
//    rotated in place, in the application table; the blueprint's main workflow (Section 11)
//    reads from a replica and writes to a new database (targetEnvPrefix).
// 4. Validation reads every value back, checks it is under version 2, verifies and opens it,
//    compares it with the source, and checks that its blind index still finds the row.
// 5. The checks are recorded, validation is completed, and the job cuts over: version 1 becomes
//    disabled, and a value still under it no longer opens.
//
// The application writes and reads its own rows with its database driver (here JDBC, connected as
// the application's user, PQCA_DB). Running services hold resolved keys for
// cache.key_ttl_seconds (default 300); this example sets 0 so each step shows at once.
//
// Run: examples/run.sh rotation (see the README).
import static java.nio.charset.StandardCharsets.UTF_8;

import dev.pqcagility.Actor;
import dev.pqcagility.Engine;
import dev.pqcagility.Json;
import dev.pqcagility.PqcaException;
import dev.pqcagility.Provisioning;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;

public class Rotation {
  static final String TABLE = "customers_example";
  static final List<String> EMAILS =
      List.of("alice@example.com", "bob@example.com", "chen@example.com", "dana@example.com", "eve@example.com");
  // Where the values live: the email column of the customer table, with its signature and blind
  // index columns next to it, and the row's key label and version columns.
  static final Map<String, Object> LAYOUT = Map.of("kind", "inline", "table", TABLE,
      "pk_columns", List.of("customer_id"), "fields", List.of(Map.of("column", "email", "searchable", true)));

  public static void main(String[] args) throws IOException, SQLException {
    Map<String, Object> config = config();
    config.put("cache", Map.of("key_ttl_seconds", 0));
    String org = newId();
    Actor planner = new Actor(newId(), newId(), "CHG-2001");
    Actor approver = new Actor(newId(), newId(), "CHG-2001");

    // ---- Setup: version 1 of the key, the field policy, and five customers under version 1
    try (Provisioning admin = new Provisioning(withDatabase(config, "PQCA_POL"))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", planner, org);
    }
    Provisioning.KeyOptions key = new Provisioning.KeyOptions(org, null, null, "HMAC-SHA512", "HMAC-SHA512", false);
    try (Provisioning provisioning = new Provisioning(withDatabase(config, "PQCA_PROV"));
        Engine engine = new Engine(config);
        Connection db = connect("PQCA_DB")) {
      Map<String, Object> v1 = provisioning.addKeyVersion("contact-pii", planner, key);
      provisioning.upsertFieldPolicy(planner, Map.of(
          "service_name", "customer-service", "table_name", TABLE, "column_name", "email",
          "classification", "sensitive_searchable", "key_label", "contact-pii",
          "blind_index_mode", "standalone", "normalization_rule", "nfc_trim_lower"));

      List<String> customers = new ArrayList<>();
      for (int i = 0; i < EMAILS.size(); i++) {
        String customer = newId();
        Map<String, Object> stored = engine.protectField(TABLE, "email", List.of(customer),
            EMAILS.get(i).getBytes(UTF_8), org, null);
        try (PreparedStatement insert = db.prepareStatement(
            "INSERT INTO app_service_example.customers_example (customer_id, org_id, display_name, email, email_ds, "
                + "email_bi, key_label, key_version, created_datetime, created_datetime_epoch) "
                + "VALUES (?::uuid, ?::uuid, ?, ?, ?, ?, ?, ?, now() AT TIME ZONE 'UTC', CAST(EXTRACT(EPOCH FROM now()) * 1000000 AS bigint))")) {
          insert.setString(1, customer);
          insert.setString(2, org);
          insert.setString(3, "Customer " + i);
          insert.setString(4, (String) stored.get("ciphertext"));
          insert.setString(5, (String) stored.get("signature"));
          insert.setString(6, (String) stored.get("blind_index"));
          insert.setString(7, (String) stored.get("key_label"));
          insert.setInt(8, ((Number) stored.get("key_version")).intValue());
          insert.executeUpdate();
        }
        customers.add(customer);
      }
      System.out.println(customers.size() + " customers under version " + v1.get("key_version") + " of " + v1.get("key_label"));
      // Kept to show at the end that a value still under version 1 no longer opens.
      Map<String, Object> before = read(db, customers.get(0));

      // ---- 1. Version 2
      Map<String, Object> v2 = provisioning.addKeyVersion("contact-pii", planner, key);
      long from = ((Number) v1.get("key_version")).longValue();
      long to = ((Number) v2.get("key_version")).longValue();
      System.out.println("version " + to + " added; version 1 is verify-and-decrypt only");

      // ---- 2. The rotation job, approved by a second person
      String job = provisioning.planRotation("contact-pii", from, to,
          "postgresql://customer-service", "postgresql://customer-service", planner, org);
      try {
        provisioning.approveRotation(job, planner);
        throw new IllegalStateException("self-approval was not refused");
      } catch (PqcaException e) {
        System.out.println("approval by the planner: refused (" + e.reason() + ")");
      }
      provisioning.approveRotation(job, approver);
      provisioning.startRotation(job, planner);
      System.out.println("rotation job " + job + " approved and started");

      // ---- 3. Re-protect the values under version 2, two per batch
      List<String> after = null;
      long rotated = 0;
      while (true) {
        Map<String, Object> progress = engine.rotateBatch(LAYOUT, TABLE, "email", to, org, after, 2, null);
        if (!((List<?>) progress.get("failed")).isEmpty()) {
          throw new IllegalStateException("not rotated: " + Json.write(progress.get("failed")));
        }
        rotated += ((Number) progress.get("rotated")).longValue();
        if (Boolean.TRUE.equals(progress.get("done"))) break;
        after = strings(progress.get("next_after"));
      }
      System.out.println(rotated + " values rotated to version " + to);

      // ---- 4. Validate before cut-over: the report so far goes back in with each batch
      Object report = null;
      Map<String, Object> result;
      after = null;
      while (true) {
        result = engine.validateBatch(LAYOUT, TABLE, "email", to, report, org, after, 2, null);
        Map<?, ?> r = (Map<?, ?>) result.get("report");
        report = r;
        if (Boolean.TRUE.equals(r.get("done"))) break;
        after = strings(r.get("next_after"));
      }
      for (Object c : (List<?>) result.get("checks")) {
        Map<?, ?> check = (Map<?, ?>) c;
        System.out.println("check " + check.get("check_type") + ": expected " + check.get("expected") + ", actual "
            + check.get("actual") + ", " + (Boolean.TRUE.equals(check.get("passed")) ? "passed" : "FAILED"));
      }

      // ---- 5. Record the checks, complete validation, cut over
      provisioning.recordChecks(job, TABLE, result.get("checks"), planner);
      if (!provisioning.completeValidation(job, planner)) {
        throw new IllegalStateException("validation failed; the job does not cut over");
      }
      provisioning.cutOver(job, "validated rotation", planner);
      System.out.println("cut over: version 1 is disabled");

      // A rotated value opens under version 2, and is still found by its email.
      Map<String, Object> now = read(db, customers.get(0));
      byte[] plaintext = engine.openField(TABLE, "email", List.of(customers.get(0)), now);
      List<String> search = engine.blindIndexQuery(TABLE, "email", "Alice@Example.com", org);
      List<String> found = new ArrayList<>();
      try (PreparedStatement select = db.prepareStatement(
          "SELECT customer_id::text FROM app_service_example.customers_example WHERE org_id = ?::uuid AND email_bi = ANY(?)")) {
        select.setString(1, org);
        select.setArray(2, db.createArrayOf("text", search.toArray()));
        try (ResultSet rows = select.executeQuery()) {
          while (rows.next()) found.add(rows.getString(1));
        }
      }
      System.out.println("version " + now.get("key_version") + ": " + new String(plaintext, UTF_8)
          + " (found by email: " + found.equals(List.of(customers.get(0))) + ")");
      // The copy taken under version 1 no longer opens.
      try {
        engine.openField(TABLE, "email", List.of(customers.get(0)), before);
        throw new IllegalStateException("a value under the disabled version opened");
      } catch (PqcaException e) {
        System.out.println("version 1 value: refused (" + e.reason() + ")");
      }
    }
  }

  /** The application's own connection, from the same settings as the library's ({prefix}_HOST,
   * _PORT, _USER, _PASSWORD, _CA_FILE), over verified TLS. TLS 1.3 only: the jvmArgs of this
   * example set jdk.tls.client.protocols. */
  static Connection connect(String prefix) throws SQLException {
    Properties p = new Properties();
    p.setProperty("user", System.getenv(prefix + "_USER"));
    p.setProperty("password", System.getenv(prefix + "_PASSWORD"));
    p.setProperty("sslmode", "verify-full");
    p.setProperty("sslrootcert", System.getenv(prefix + "_CA_FILE"));
    String database = System.getenv().getOrDefault(prefix + "_DATABASE", "pqca");
    return DriverManager.getConnection("jdbc:postgresql://" + System.getenv(prefix + "_HOST") + ":"
        + System.getenv(prefix + "_PORT") + "/" + database, p);
  }

  /** The stored form of a customer's email, as the application reads it from its row. */
  static Map<String, Object> read(Connection db, String customer) throws SQLException {
    try (PreparedStatement select = db.prepareStatement(
        "SELECT org_id::text, key_label, key_version, email, email_ds, email_bi "
            + "FROM app_service_example.customers_example WHERE customer_id = ?::uuid")) {
      select.setString(1, customer);
      try (ResultSet row = select.executeQuery()) {
        row.next();
        Map<String, Object> stored = new LinkedHashMap<>();
        stored.put("org_id", row.getString(1));
        stored.put("key_label", row.getString(2));
        stored.put("key_version", row.getInt(3));
        stored.put("ciphertext", row.getString(4));
        stored.put("signature", row.getString(5));
        stored.put("blind_index", row.getString(6));
        return stored;
      }
    }
  }

  static List<String> strings(Object list) {
    List<String> out = new ArrayList<>();
    for (Object o : (List<?>) list) out.add((String) o);
    return out;
  }

  /** The configuration file: PQCA_CONFIG, or config/development.json next to this file. */
  static Map<String, Object> config() throws IOException {
    String file = System.getenv().getOrDefault("PQCA_CONFIG", "config/development.json");
    return Json.readObject(Files.readString(Path.of(file)));
  }

  /** The same configuration, connecting under another environment prefix (another database user).
   * In a deployment, the provisioning service has its own configuration file. */
  static Map<String, Object> withDatabase(Map<String, Object> config, String prefix) {
    @SuppressWarnings("unchecked")
    Map<String, Object> database = new LinkedHashMap<>((Map<String, Object>) config.get("database"));
    database.put("env_prefix", prefix);
    Map<String, Object> copy = new LinkedHashMap<>(config);
    copy.put("database", database);
    return copy;
  }

  /** A UUIDv7. */
  static String newId() {
    byte[] b = new byte[16];
    RANDOM.nextBytes(b);
    long ms = System.currentTimeMillis();
    for (int i = 0; i < 6; i++) b[i] = (byte) (ms >>> (40 - 8 * i));
    b[6] = (byte) (0x70 | (b[6] & 0x0f));
    b[8] = (byte) (0x80 | (b[8] & 0x3f));
    ByteBuffer buffer = ByteBuffer.wrap(b);
    return new UUID(buffer.getLong(), buffer.getLong()).toString();
  }

  private static final SecureRandom RANDOM = new SecureRandom();
}

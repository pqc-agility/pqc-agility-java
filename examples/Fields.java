// Protect, search, and open a field: a customer's email address.
//
// Setup, done once by the provisioning service: a policy profile for the tenant, a key version,
// and a field policy. Then the application protects the email before it writes the row, finds the
// row by email through the blind index, and opens the value it reads back.
//
// Everything starts from one configuration file (config/development.json). Each part reads its
// database connection from the environment under its own prefix, so each connects as its own
// database user with only the rights it needs: PQCA_POL (policy administration), PQCA_PROV
// (provisioning), and PQCA_DB (the application). The application writes and reads its rows with
// its own database driver; here the stored form is kept in a variable.
//
// Run: examples/run.sh fields (see the README).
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public class Fields {
  public static void main(String[] args) throws IOException {
    Map<String, Object> config = config();
    String org = newId(); // the tenant
    Actor actor = new Actor(newId(), newId(), "CHG-1001");

    // ---- Setup (once): policy, key version, field policy

    // The policy administrator assigns a policy profile to the tenant.
    try (Provisioning admin = new Provisioning(withDatabase(config, "PQCA_POL"))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", actor, org);
    }

    // The provisioning service creates the keys and says how the column is protected.
    try (Provisioning provisioning = new Provisioning(withDatabase(config, "PQCA_PROV"))) {
      Map<String, Object> binding = provisioning.addKeyVersion("customer-pii", actor,
          new Provisioning.KeyOptions(org, null, null, "HMAC-SHA512", "HMAC-SHA512", false));
      System.out.println("key version " + binding.get("key_version") + " of " + binding.get("key_label"));
      provisioning.upsertFieldPolicy(actor, Map.of(
          "service_name", "customer-service", "table_name", "customers_example", "column_name", "email",
          "classification", "sensitive_searchable", "key_label", "customer-pii", "blind_index_mode", "standalone",
          "normalization_rule", "nfc_trim_lower")); // search ignores case and surrounding spaces
    }

    // ---- The application: protect, search, open

    try (Engine engine = new Engine(config)) {
      // Protect the email before writing the row: the stored form goes into the row's columns.
      String customer = newId();
      Map<String, Object> stored = engine.protectField("customers_example", "email", List.of(customer),
          "alice@example.com".getBytes(UTF_8), org, null);

      // Find the row by email: one blind index per usable key version.
      // SELECT ... WHERE org_id = ? AND email_bi = ANY(?)
      List<String> search = engine.blindIndexQuery("customers_example", "email", " Alice@Example.com", org);
      if (!search.contains(stored.get("blind_index"))) throw new IllegalStateException("the blind index does not find the row");
      System.out.println("found customer " + customer + " by email");

      // Open the value read back: the signature is checked before decryption.
      byte[] plaintext = engine.openField("customers_example", "email", List.of(customer), stored);
      System.out.println("email: " + new String(plaintext, UTF_8));

      // A value moved to another row does not open: the row's key is part of what is signed.
      try {
        engine.openField("customers_example", "email", List.of(newId()), stored);
        throw new IllegalStateException("a moved value opened");
      } catch (PqcaException e) {
        System.out.println("moved to another row: refused (" + e.reason() + ")");
      }
    }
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

// The public-key envelope: a field protected with a key pair (X25519MLKEM768 and ML-DSA-65)
// instead of a shared key, for example where many services write a value and few may read it.
//
// Run: examples/run.sh envelope (see the README).
import static java.nio.charset.StandardCharsets.UTF_8;

import dev.pqcagility.Actor;
import dev.pqcagility.Engine;
import dev.pqcagility.Json;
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

public class Envelope {
  public static void main(String[] args) throws IOException {
    Map<String, Object> config = config();
    String org = newId();
    Actor actor = new Actor(newId(), newId(), "CHG-1002");

    // ---- Setup (once)
    try (Provisioning admin = new Provisioning(withDatabase(config, "PQCA_POL"))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", actor, org);
    }
    try (Provisioning provisioning = new Provisioning(withDatabase(config, "PQCA_PROV"))) {
      // The public-key envelope: a key pair instead of a shared encryption key.
      provisioning.addKeyVersion("customer-intake", actor,
          new Provisioning.KeyOptions(org, null, "X25519MLKEM768", "ML-DSA-65", null, false));
      provisioning.upsertFieldPolicy(actor, Map.of(
          "service_name", "customer-service", "table_name", "customers_example", "column_name", "date_of_birth",
          "classification", "sensitive", "key_label", "customer-intake", "blind_index_mode", "none"));
    }

    // ---- Protect (what the writer does) and open (what the reader does)
    try (Engine engine = new Engine(config)) {
      List<String> row = List.of(newId());
      Map<String, Object> stored = engine.protectField("customers_example", "date_of_birth", row,
          "1990-04-17".getBytes(UTF_8), org, null);
      // The stored value carries its key encapsulation (1,120 bytes for X25519MLKEM768) and the
      // ML-DSA-65 signature (3,309 bytes), encoded as text.
      System.out.println("stored: value " + ((String) stored.get("ciphertext")).length() + " characters, signature "
          + ((String) stored.get("signature")).length() + " characters");
      byte[] opened = engine.openField("customers_example", "date_of_birth", row, stored);
      System.out.println("date of birth: " + new String(opened, UTF_8));

      // Every value has its own data key: the same date protected twice looks different.
      Map<String, Object> again = engine.protectField("customers_example", "date_of_birth", row,
          "1990-04-17".getBytes(UTF_8), org, null);
      System.out.println("same date, different stored value: " + !again.get("ciphertext").equals(stored.get("ciphertext")));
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

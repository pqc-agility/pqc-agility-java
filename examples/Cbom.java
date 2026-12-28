// The live CBOM: a CycloneDX 1.6 export of the keys and algorithms the library manages, for your
// inventory. It never contains key material or secret-store references.
//
// Run: examples/run.sh cbom (see the README).
import dev.pqcagility.Actor;
import dev.pqcagility.Json;
import dev.pqcagility.Provisioning;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.TreeSet;
import java.util.Map;
import java.util.UUID;

public class Cbom {
  public static void main(String[] args) throws IOException {
    Map<String, Object> config = config();
    String org = newId();
    Actor actor = new Actor(newId(), newId(), "CHG-1006");

    // ---- Two purposes: a shared key for search and a public-key envelope for intake.
    try (Provisioning admin = new Provisioning(withDatabase(config, "PQCA_POL"))) {
      admin.assignProfile("NIST_FIPS", "2026-01-01", actor, org);
    }
    try (Provisioning provisioning = new Provisioning(withDatabase(config, "PQCA_PROV"))) {
      provisioning.addKeyVersion("inventory-pii", actor,
          new Provisioning.KeyOptions(org, null, null, "HMAC-SHA512", "HMAC-SHA512", false));
      provisioning.addKeyVersion("inventory-intake", actor,
          new Provisioning.KeyOptions(org, null, "X25519MLKEM768", "ML-DSA-65", "HMAC-SHA512", false));

      // ---- Export: CycloneDX 1.6.
      Map<String, Object> cbom = provisioning.exportCbom(false, false);
      String text = Json.write(cbom);
      System.out.println(cbom.get("bomFormat") + " " + cbom.get("specVersion") + ", " + text.length() + " bytes");
      // The algorithms in the export (this database may hold keys from other examples too).
      TreeSet<String> algorithms = new TreeSet<>();
      if (cbom.get("components") instanceof List<?> components) {
        for (Object c : components) {
          Map<?, ?> component = (Map<?, ?>) c;
          if (component.get("cryptoProperties") instanceof Map<?, ?> properties
              && "algorithm".equals(properties.get("assetType"))) {
            algorithms.add((String) component.get("name"));
          }
        }
      }
      System.out.println("algorithms: " + String.join(", ", algorithms));
      Files.writeString(Path.of(System.getProperty("java.io.tmpdir"), "live-cbom.json"), text);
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

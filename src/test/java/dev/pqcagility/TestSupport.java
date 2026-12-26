package dev.pqcagility;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Shared test helpers. */
final class TestSupport {
  private TestSupport() {}

  static final SecureRandom RNG = new SecureRandom();

  /** The Rust repository, pinned as the rust submodule. */
  static final Path RUST = Path.of(System.getProperty("pqca.rust", "rust"));

  static final Map<String, Object> CORE = Map.of("config_version", 1, "profile", "development", "io", "native");
  static final Map<String, Object> PROVIDER = Map.of("config_version", 1, "profile", "development");

  static byte[] random(int n) {
    byte[] b = new byte[n];
    RNG.nextBytes(b);
    return b;
  }

  static String b64(byte[] b) {
    return Base64.getEncoder().encodeToString(b);
  }

  /** A canonical lowercase UUIDv7. */
  static String uuid7() {
    byte[] b = random(16);
    long ms = System.currentTimeMillis();
    for (int i = 0; i < 6; i++) b[i] = (byte) (ms >>> (8 * (5 - i)));
    b[6] = (byte) (0x70 | (b[6] & 0x0f));
    b[8] = (byte) (0x80 | (b[8] & 0x3f));
    String h = HexFormat.of().formatHex(b);
    return h.substring(0, 8) + "-" + h.substring(8, 12) + "-" + h.substring(12, 16) + "-" + h.substring(16, 20)
        + "-" + h.substring(20);
  }

  static Map<String, Object> map(Object... kv) {
    Map<String, Object> m = new LinkedHashMap<>();
    for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
    return m;
  }

  /** A symmetric field key set (AES-256-CTR, HMAC-SHA512) for the core: encryption, authentication. */
  static List<Map<String, Object>> fieldKeys(String label) {
    Map<String, Object> binding = map("org_id", uuid7(), "key_label", label, "key_version", 1);
    return List.of(
        map("binding", binding, "status", "active", "cipher", "AES-256-CTR", "mode", "symmetric",
            "key_b64", b64(random(32))),
        map("binding", binding, "status", "active", "algorithm", "HMAC-SHA512", "secret_b64", b64(random(64))));
  }

  static String importKeys(Core core, String label) {
    List<Map<String, Object>> k = fieldKeys(label);
    return core.importFieldKeys(k.get(0), k.get(1), null);
  }

  static PqcaException reason(String expected, org.junit.jupiter.api.function.Executable e) {
    PqcaException x = org.junit.jupiter.api.Assertions.assertThrows(PqcaException.class, e);
    org.junit.jupiter.api.Assertions.assertEquals(expected, x.reason(), x.getMessage());
    return x;
  }
}

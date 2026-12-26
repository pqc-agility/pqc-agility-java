package dev.pqcagility;

import java.util.LinkedHashMap;
import java.util.Map;

/** PQC Agility for Java: entry points that need no handle. */
public final class Pqca {
  private Pqca() {}

  /** The native library's version, for example {@code 0.1.0-beta.7}. */
  public static String version() {
    return NativeLib.api().pqca_version();
  }

  /** A request object from key, value pairs (values may be null: sent as JSON null). */
  static Map<String, Object> req(Object... kv) {
    if (kv.length % 2 != 0) throw new IllegalArgumentException("pairs expected");
    Map<String, Object> m = new LinkedHashMap<>();
    for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
    return m;
  }
}

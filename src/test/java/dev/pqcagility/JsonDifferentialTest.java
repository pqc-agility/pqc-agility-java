package dev.pqcagility;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.jna.Memory;
import com.sun.jna.ptr.LongByReference;
import com.sun.jna.ptr.PointerByReference;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The same JSON texts, read by this package's strict reader and by the Rust core's: both must accept
 * or refuse each one alike, except where listed in {@link #KNOWN}.
 */
class JsonDifferentialTest {
  /** Texts the two read differently on purpose, and why. */
  static final Map<String, String> KNOWN = Map.of(
      "{}\u0000", "A C string ends at NUL, so the core sees only {}; the package never sends a NUL (cstr refuses it)");

  static List<String> corpus() {
    List<String> c = new ArrayList<>(List.of(
        "0", "-0", "01", "-01", "1.", ".5", "1.5", "-1.5e3", "1e5", "1E+5", "1e-5", "1e400", "-1e400",
        "1e-400", "1" + "0".repeat(400), "-1" + "0".repeat(400), "1e308", "2e308", "123456789012345678901234567890", "-123456789012345678901234567890",
        "18446744073709551615", "18446744073709551616", "-9223372036854775809", "0x10", "+1", "NaN",
        "Infinity", "-", "1e", "true", "false", "null", "True", "nul", "\"\"", "\"a\"", "\"\\u0000\"",
        "\"\\ud83d\\ude00\"", "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\u0041\"", "\"\\x\"", "\"\\'\"",
        "\"\\/\"", "\"\u0001\"", "\"\u001f\"", "\"\u007f\"", "\"\t\"", "\"\u2028\"", "\"unterminated",
        "[]", "[1,]", "[,1]", "[1 2]", "{}", "{\"a\":1}", "{\"a\":1,}", "{a:1}", "{'a':1}",
        "{\"a\":1,\"a\":2}", "{\"a\":{\"b\":1,\"b\":1}}", "[{\"a\":1},{\"a\":1}]", "{\"a\":1,\"\\u0061\":2}",
        "{\"\":1,\"\":2}", "{\"a\" 1}", "", " ", "1 2", "{} x", " {} ", "\t\n\r{}\t\n\r",
        "\u00a0{}", "\ufeff{}", "{}\u0000", "/*c*/{}", "[1]//c"));
    for (int d : new int[] {127, 128, 129, 200}) {
      c.add("[".repeat(d) + "]".repeat(d));
      c.add("{\"a\":".repeat(d) + "1" + "}".repeat(d));
    }
    return c;
  }

  static boolean javaAccepts(String text) {
    try {
      Json.read(text);
      return true;
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  /** The core reads the request before anything else: "not JSON" and "twice" are its refusals. */
  static boolean coreAccepts(long h, String text) {
    NativeLib.Api api = NativeLib.api();
    Memory op = NativeLib.cstr("digest");
    // Past cstr's NUL check, to show what the core reads.
    byte[] b = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    Memory req = new Memory(b.length + 1L);
    req.write(0, b, 0, b.length);
    req.setByte(b.length, (byte) 0);
    PointerByReference resp = new PointerByReference();
    PointerByReference err = new PointerByReference();
    int code = api.pqca_core_call(h, op, req, resp, err);
    NativeLib.take(resp.getValue());
    if (code == 0) return true;
    String detail = String.valueOf(NativeLib.fail(code, err.getValue()).detail());
    return !(detail.contains("not JSON") || detail.contains("appears twice"));
  }

  @Test
  void javaAndTheCoreAcceptAndRefuseTheSameTexts() {
    NativeLib.Api api = NativeLib.api();
    LongByReference out = new LongByReference();
    PointerByReference err = new PointerByReference();
    Memory cfg = NativeLib.cstr("{\"config_version\":1,\"profile\":\"development\"}");
    int code = api.pqca_core_open(cfg, out, err);
    if (code != 0) throw NativeLib.fail(code, err.getValue());
    long h = out.getValue();
    Map<String, String> differ = new LinkedHashMap<>();
    try {
      for (String t : corpus()) {
        boolean j = javaAccepts(t);
        boolean c = coreAccepts(h, t);
        String shown = t.length() > 40 ? t.substring(0, 20) + "...(" + t.length() + ")" : t;
        if (j != c && !KNOWN.containsKey(t)) differ.put(shown, "java " + (j ? "accepts" : "refuses") + ", core " + (c ? "accepts" : "refuses"));
      }
    } finally {
      api.pqca_core_close(h);
    }
    assertEquals(Map.of(), differ);
  }

  @Test
  void theWriterRefusesWhatTheCoreWouldRefuse() {
    Object deep = List.of();
    for (int i = 1; i < Json.MAX_DEPTH; i++) deep = List.of(deep);
    assertEquals(Json.MAX_DEPTH * 2, Json.write(deep).length());
    Object deeper = List.of(deep);
    org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> Json.write(deeper));
    org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
        () -> Json.write(new java.math.BigDecimal("1e400")));
    org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
        () -> Json.write(java.math.BigInteger.TEN.pow(400)));
    assertEquals("invalid_request",
        org.junit.jupiter.api.Assertions.assertThrows(PqcaException.class, () -> NativeLib.cstr("digest\0x")).reason());
  }

  /** The spec's json-text-v1: how the core reads each text, recorded by the core itself. */
  @Test
  @SuppressWarnings("unchecked")
  void javaReadsJsonTextV1AsTheCoreDoes() throws java.io.IOException {
    java.nio.file.Path file = TestSupport.RUST.resolve("spec/conformance/vectors/json-text-v1.json");
    Map<String, Object> suite = (Map<String, Object>) Json.read(java.nio.file.Files.readString(file));
    List<Object> texts = (List<Object>) suite.get("texts");
    List<String> differ = new ArrayList<>();
    for (Object o : texts) {
      Map<String, Object> t = (Map<String, Object>) o;
      String text;
      if (t.containsKey("text")) {
        text = (String) t.get("text");
      } else {
        Map<String, Object> n = (Map<String, Object>) t.get("nested");
        int depth = ((Number) n.get("depth")).intValue();
        text = n.get("kind").equals("arrays") ? "[".repeat(depth) + "]".repeat(depth)
            : "{\"a\":".repeat(depth) + "1" + "}".repeat(depth);
      }
      if (KNOWN.containsKey(text)) continue;
      if (javaAccepts(text) != t.get("core").equals("parsed")) differ.add(text.length() > 40 ? text.substring(0, 40) + "…" : text);
    }
    assertEquals(List.of(), differ);
    org.junit.jupiter.api.Assertions.assertTrue(texts.size() >= 79, "the suite has " + texts.size() + " texts");
  }
}

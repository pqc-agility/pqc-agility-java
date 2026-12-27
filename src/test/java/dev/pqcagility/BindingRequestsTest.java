package dev.pqcagility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * The adapter's own refusals (interface contracts, Section 4.6), case by case from the spec's
 * binding-requests-v1 suite: every case is mapped to Java values here, or named as one Java cannot
 * express.
 */
class BindingRequestsTest {
  private static final Map<String, Object> CONFIG = Map.of("config_version", 1, "profile", "development");

  /** Java can build every case. */
  private static final Set<String> NOT_EXPRESSIBLE = Set.of();

  private static Object nested(int levels) {
    Object v = List.of();
    for (int i = 1; i < levels; i++) v = List.of(v);
    return v;
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private static Map<String, Function<Core, Object>> cases() {
    return Map.ofEntries(
        Map.entry("closed_handle", c -> {
          Core core = new Core(CONFIG);
          core.close();
          return core.call("random_bytes", Map.of("length", 4));
        }),
        Map.entry("unknown_operation", c -> c.call("not_an_operation", Map.of())),
        Map.entry("unknown_operation_not_name_like", c -> c.call("PQCA-CANARY-1", Map.of())),
        Map.entry("operation_with_nul", c -> c.call("random_bytes\0x", Map.of("length", 4))),
        Map.entry("number_nan", c -> c.call("random_bytes", Map.of("length", Double.NaN))),
        Map.entry("number_positive_infinity", c -> c.call("random_bytes", Map.of("length", Double.POSITIVE_INFINITY))),
        Map.entry("number_negative_infinity", c -> c.call("random_bytes", Map.of("length", Double.NEGATIVE_INFINITY))),
        Map.entry("number_beyond_double", c -> c.call("random_bytes", Map.of("length", BigInteger.TEN.pow(400)))),
        Map.entry("key_not_text", c -> c.call("random_bytes", (Map) Map.of("length", 4, 1, true))),
        Map.entry("text_not_unicode", c -> c.call("digest", Map.of("algorithm", "\ud800", "data_b64", ""))),
        Map.entry("type_without_json_form", c -> c.call("random_bytes", Map.of("length", new Object()))),
        Map.entry("nested_128", c -> c.call("random_bytes", Map.of("length", 4, "x", nested(127)))),
        Map.entry("nested_127", c -> c.call("random_bytes", Map.of("length", 4, "x", nested(126)))),
        Map.entry("nul_in_c_string", c -> NativeLib.cstr("random_bytes\0x")),
        Map.entry("nul_inside_request_text", c -> c.digest("SHA-256", "a\0b".getBytes(StandardCharsets.UTF_8))));
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> suite() throws IOException {
    return (Map<String, Object>) Json.read(Files.readString(TestSupport.RUST.resolve("spec/conformance/bindings/binding-requests-v1.json")));
  }

  @Test
  @SuppressWarnings("unchecked")
  void everyCaseIsMappedOrNamed() throws IOException {
    for (Object o : (List<Object>) suite().get("cases")) {
      String id = (String) ((Map<String, Object>) o).get("id");
      assertTrue(cases().containsKey(id) || NOT_EXPRESSIBLE.contains(id), id);
    }
  }

  @Test
  @SuppressWarnings("unchecked")
  void everyCaseGivesTheContractsAnswer() throws IOException {
    Map<String, Object> suite = suite();
    List<Object> boundary = ((Map<String, Object>) suite.get("messages")).values().stream()
        .filter(m -> !((String) m).contains("<")).toList();
    Map<String, Function<Core, Object>> cases = cases();
    for (Object o : (List<Object>) suite.get("cases")) {
      Map<String, Object> c = (Map<String, Object>) o;
      String id = (String) c.get("id");
      if (!cases.containsKey(id)) continue;
      boolean refusedByAdapter = !Boolean.FALSE.equals(c.get("boundary"));
      try (Core core = new Core(CONFIG)) {
        Object result = cases.get(id).apply(core);
        if (refusedByAdapter) fail(id + ": no refusal");
        if (id.equals("nul_inside_request_text")) assertEquals(32, ((byte[]) result).length, id);
      } catch (PqcaException e) {
        if (!refusedByAdapter) {
          assertFalse(boundary.contains(e.detail()), id + ": answered by the adapter");
          continue;
        }
        assertEquals(c.get("reason"), e.reason(), id);
        assertEquals(((String) c.get("message")).replace("<version>", Pqca.version()), e.detail(), id);
      }
    }
  }
}

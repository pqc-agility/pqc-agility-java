package dev.pqcagility;

import static dev.pqcagility.TestSupport.CORE;
import static dev.pqcagility.TestSupport.PROVIDER;
import static dev.pqcagility.TestSupport.RUST;
import static dev.pqcagility.TestSupport.map;
import static dev.pqcagility.TestSupport.reason;
import static dev.pqcagility.TestSupport.uuid7;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.jna.Pointer;
import com.sun.jna.ptr.LongByReference;
import com.sun.jna.ptr.PointerByReference;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/** The binding against the C header and the library, without a database. */
class WithoutDatabaseTest {
  static final Path HEADER = RUST.resolve("crates/pqc-agility-ffi/include/pqc_agility.h");
  static final List<String> KINDS = List.of("engine", "provisioning", "erasure", "core");

  /** Each declaration naming pqca_ as "return name(param types)", in the header's types. */
  static Set<String> declarations(String text) {
    text = text.replaceAll("(?s)/\\*.*?\\*/", " ");
    StringBuilder kept = new StringBuilder();
    for (String l : text.split("\n")) if (!l.strip().startsWith("#")) kept.append(l).append('\n');
    text = kept.toString().replace("extern \"C\" {", " ").replace("}", " ");
    Set<String> out = new TreeSet<>();
    Pattern p = Pattern.compile("^(.*?)\\b(pqca_[a-z_0-9]+)\\s*\\((.*)\\)$");
    for (String d : text.split(";")) {
      Matcher m = p.matcher(d.replaceAll("\\s+", " ").strip());
      if (!m.matches()) continue;
      List<String> params = new ArrayList<>();
      if (!m.group(3).strip().equals("void")) {
        for (String q : m.group(3).split(",")) {
          params.add(q.strip().replaceAll("\\s*\\b[a-z_]+$", "").replaceAll("\\s+\\*", " *"));
        }
      }
      out.add(m.group(1).strip().replaceAll("\\s+\\*", " *") + " " + m.group(2) + "(" + String.join(", ", params) + ")");
    }
    return out;
  }

  /** NativeLib.Api's methods in the header's types. */
  static Set<String> ours() {
    Set<String> out = new TreeSet<>();
    for (Method m : NativeLib.Api.class.getDeclaredMethods()) {
      String name = m.getName();
      Matcher k = Pattern.compile("pqca_(engine|provisioning|erasure|core)_").matcher(name);
      String handle = k.find() ? "pqca_" + k.group(1) : null;
      List<String> params = new ArrayList<>();
      for (Class<?> t : m.getParameterTypes()) {
        if (t == Pointer.class) params.add(name.equals("pqca_string_free") ? "char *" : "const char *");
        else if (t == LongByReference.class) params.add(handle + " *");
        else if (t == PointerByReference.class) params.add("char **");
        else if (t == long.class) params.add(handle);
        else throw new AssertionError(name + ": " + t);
      }
      Class<?> r = m.getReturnType();
      String ret = r == String.class ? "const char *" : r == int.class ? "int" : r == void.class ? "void" : "?";
      out.add(ret + " " + name + "(" + String.join(", ", params) + ")");
    }
    return out;
  }

  @Test
  void declarationsMatchTheHeader() throws IOException {
    assertEquals(declarations(Files.readString(HEADER)), ours());
  }

  @Test
  void everyHandleInTheHeaderHasAClass() throws IOException {
    Matcher m = Pattern.compile("typedef uint64_t pqca_([a-z_]+);").matcher(Files.readString(HEADER));
    Set<String> handles = new TreeSet<>();
    while (m.find()) handles.add(m.group(1));
    assertEquals(new TreeSet<>(KINDS), handles);
  }

  @Test
  void everyMethodNamesAnOperationTheLibraryListsForItsHandle() throws IOException {
    String lists = Files.readString(RUST.resolve("crates/pqc-agility-ffi/src/lib.rs"));
    Path src = Path.of("src/main/java/dev/pqcagility");
    Map<String, String> classes = Map.of("engine", "Engine", "provisioning", "Provisioning", "erasure", "Erasure",
        "core", "Core");
    for (String kind : KINDS) {
      Matcher block = Pattern.compile("pub const " + kind.toUpperCase() + ": &\\[&str\\] = &\\[([\\s\\S]*?)\\];")
          .matcher(lists);
      assertTrue(block.find(), kind);
      Set<String> listed = new TreeSet<>();
      Matcher q = Pattern.compile("\"([a-z_]+)\"").matcher(block.group(1));
      while (q.find()) listed.add(q.group(1));
      String body = Files.readString(src.resolve(classes.get(kind) + ".java"));
      Set<String> used = new TreeSet<>();
      Matcher c = Pattern.compile("call\\(\"([a-z_]+)\"").matcher(body);
      while (c.find()) used.add(c.group(1));
      assertFalse(used.isEmpty(), kind);
      used.removeAll(listed);
      assertEquals(Set.of(), used, kind);
    }
  }

  @Test
  void version() {
    assertTrue(Pqca.version().matches("\\d+\\.\\d+\\.\\d+.*"), Pqca.version());
  }

  @Test
  void unknownOperationNamesAreEchoedOnlyWhenTheyLookLikeNames() {
    try (Core core = new Core(PROVIDER)) {
      assertTrue(reason("unsupported", () -> core.call("not_an_operation", Map.of())).getMessage()
          .contains("not_an_operation"));
      for (String op : List.of("00112233445566778899aabbccddeeff", "PQCA-CANARY-1", "a".repeat(41))) {
        assertFalse(reason("unsupported", () -> core.call(op, Map.of())).getMessage().contains(op), op);
      }
    }
  }

  /** A deployment configuration (spec interfaces/schemas/deployment-config-v1.schema.json). */
  static Map<String, Object> config(String prefix) {
    return map("config_version", 1, "profile", "development",
        "crypto", map("backend", "auto", "core_providers", List.of("aws-lc", "rustcrypto")),
        "io", "rust",
        "database", map("kind", "postgresql", "env_prefix", prefix),
        "secrets", map("kind", "dev_database", "schema", "security_keys_dev"));
  }

  @Test
  void configurationErrors() {
    reason("invalid_config", () -> new Engine(map("service_name", "x")).close());
    Map<String, Object> production = config("PQCA_UNSET");
    production.put("service_name", "x");
    production.put("profile", "production");
    assertTrue(reason("invalid_config", () -> new Engine(production).close()).detail().contains("development"));
  }

  @Test
  void theSpecsInvalidDeploymentExamplesAreRefused() throws IOException {
    Path dir = RUST.resolve("spec/interfaces/examples/deployment/invalid");
    List<Path> files;
    try (Stream<Path> s = Files.list(dir)) {
      files = s.filter(f -> f.toString().endsWith(".json")).sorted().toList();
    }
    assertTrue(files.size() >= 4);
    for (Path f : files) {
      Map<String, Object> cfg = Json.readObject(Files.readString(f));
      PqcaException e = org.junit.jupiter.api.Assertions.assertThrows(PqcaException.class,
          () -> new Engine(cfg).close(), f.toString());
      assertEquals("invalid_config", e.reason(), f.toString());
    }
  }

  @Test
  void theCoreRefusesTheEngineForm() {
    Map<String, Object> c = new java.util.HashMap<>(CORE);
    c.put("io", "rust");
    assertTrue(reason("invalid_config", () -> new Core(c).close()).detail().contains("engine form"));
  }

  @Test
  void uuid7Helper() {
    assertTrue(uuid7().matches("[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"));
  }
}

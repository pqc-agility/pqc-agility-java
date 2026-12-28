package dev.pqcagility;

import com.sun.jna.Memory;
import com.sun.jna.ptr.LongByReference;
import com.sun.jna.ptr.PointerByReference;
import java.lang.ref.Cleaner;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * A handle of the C ABI: an engine, provisioning, erasure or core handle. Handles are safe to use
 * from many threads; close them with {@link #close()} or try-with-resources. A handle the
 * application never closes is closed when it is collected.
 */
public abstract class Handle implements AutoCloseable {
  private static final Cleaner CLEANER = Cleaner.create();
  private static final Pattern NAME = Pattern.compile("[a-z_]{1,40}");

  /** Each handle kind's operations as the loaded library reports them, asked once per process. */
  private static final Map<String, Set<String>> OPERATIONS = new ConcurrentHashMap<>();

  private final String kind;
  private final AtomicLong handle;
  private final Cleaner.Cleanable cleanable;

  Handle(String kind, Map<String, ?> config) {
    this.kind = kind;
    long h = open(kind, requestJson(withRuntime(kind, config)));
    this.handle = new AtomicLong(h);
    this.cleanable = CLEANER.register(this, new Closer(kind, this.handle));
  }

  /** The engine records the runtime in the provider inventory (the CBOM's modules). */
  private static Map<String, ?> withRuntime(String kind, Map<String, ?> config) {
    if (!"engine".equals(kind) || config == null || config.containsKey("language_runtime")) return config;
    Map<String, Object> copy = new LinkedHashMap<>(config);
    copy.put("language_runtime", "Java " + Runtime.version());
    return copy;
  }

  /** Closes a handle nobody closed (it must not refer to the Handle itself). */
  private record Closer(String kind, AtomicLong handle) implements Runnable {
    @Override
    public void run() {
      long h = handle.getAndSet(0);
      if (h != 0) closeNative(kind, h);
    }
  }

  private static long open(String kind, String configJson) {
    NativeLib.Api api = NativeLib.api();
    Memory cfg = NativeLib.cstr(configJson);
    LongByReference out = new LongByReference();
    PointerByReference err = new PointerByReference();
    try {
      int code = switch (kind) {
        case "engine" -> api.pqca_engine_open(cfg, out, err);
        case "provisioning" -> api.pqca_provisioning_open(cfg, out, err);
        case "erasure" -> api.pqca_erasure_open(cfg, out, err);
        case "core" -> api.pqca_core_open(cfg, out, err);
        default -> throw new IllegalArgumentException(kind);
      };
      if (code != 0) throw NativeLib.fail(code, err.getValue());
      return out.getValue();
    } finally {
      cfg.clear();
    }
  }

  private static void closeNative(String kind, long h) {
    NativeLib.Api api = NativeLib.api();
    switch (kind) {
      case "engine" -> api.pqca_engine_close(h);
      case "provisioning" -> api.pqca_provisioning_close(h);
      case "erasure" -> api.pqca_erasure_close(h);
      case "core" -> api.pqca_core_close(h);
      default -> throw new IllegalArgumentException(kind);
    }
  }

  /** The handle kind: engine, provisioning, erasure or core. */
  public final String kind() {
    return kind;
  }

  /**
   * Runs a named operation of this handle with a request object (snake_case keys as in the C
   * ABI) and returns the answer. The typed methods of the subclasses call this.
   */
  public Map<String, Object> call(String operation, Map<String, ?> request) {
    long h = handle.get();
    if (h == 0) throw new PqcaException("closed", "the handle is closed");
    known(operation, h);
    return raw(h, operation, request);
  }

  private void known(String operation, long h) {
    if (operation.equals("operations")) return;
    Set<String> ops = OPERATIONS.computeIfAbsent(kind, k -> {
      try {
        Object list = raw(h, "operations", Map.of()).get("operations");
        Set<String> s = new HashSet<>();
        if (list instanceof List<?> l) for (Object o : l) if (o instanceof String n) s.add(n);
        return s;
      } catch (PqcaException e) {
        if (!e.reason().equals("invalid_request")) throw e;
        return Set.of("*"); // an older library that cannot list them: let it answer
      }
    });
    if (!ops.contains("*") && !ops.contains(operation)) {
      throw new PqcaException("unsupported", "the native library " + Pqca.version() + " has no pqca_" + kind
          + " operation " + shown(operation));
    }
  }

  /**
   * A request or configuration as JSON. What JSON cannot hold, or the core would refuse (NaN,
   * infinite or out-of-range numbers, nesting past {@value Json#MAX_DEPTH} levels, values with no
   * JSON form), fails with reason {@code invalid_request} before the call. The message names the
   * problem, never the value.
   */
  static String requestJson(Object value) {
    try {
      return Json.write(value);
    } catch (IllegalArgumentException e) {
      // The adapter's refusals 3 and 4 (interface contracts, Section 4.6), with their exact messages.
      throw new PqcaException("invalid_request",
          Json.TOO_DEEP.equals(e.getMessage()) ? Json.TOO_DEEP : "a value in the request has no JSON form");
    }
  }

  /** An operation name for an error message: shown only when it looks like one, so a secret
   * passed by mistake is never echoed. */
  static String shown(String name) {
    return name != null && NAME.matcher(name).matches() ? name : "(name not shown)";
  }

  private Map<String, Object> raw(long h, String operation, Map<String, ?> request) {
    NativeLib.Api api = NativeLib.api();
    Memory op = NativeLib.cstr(operation);
    Memory req = NativeLib.cstr(requestJson(request));
    PointerByReference resp = new PointerByReference();
    PointerByReference err = new PointerByReference();
    try {
      int code = switch (kind) {
        case "engine" -> api.pqca_engine_call(h, op, req, resp, err);
        case "provisioning" -> api.pqca_provisioning_call(h, op, req, resp, err);
        case "erasure" -> api.pqca_erasure_call(h, op, req, resp, err);
        case "core" -> api.pqca_core_call(h, op, req, resp, err);
        default -> throw new IllegalArgumentException(kind);
      };
      if (code != 0) {
        NativeLib.take(resp.getValue());
        throw NativeLib.fail(code, err.getValue());
      }
      String text = NativeLib.take(resp.getValue());
      return text == null || text.isEmpty() ? new java.util.LinkedHashMap<>() : Json.readObject(text);
    } finally {
      req.clear();
    }
  }

  /**
   * Releases the handle. Calls still running finish first; later calls fail with reason
   * {@code closed}. Closing twice does nothing.
   */
  @Override
  public void close() {
    cleanable.clean();
  }

  // ---- Helpers for the subclasses

  static String b64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  static byte[] unb64(Object text) {
    if (!(text instanceof String s)) throw new PqcaException("internal", "the library answered without the expected field");
    return Base64.getDecoder().decode(s);
  }

  static String str(Object v) {
    return v == null ? null : v.toString();
  }

  static long num(Object v) {
    if (v instanceof Number n) return n.longValue();
    if (v instanceof String s) {
      try {
        return Long.parseLong(s);
      } catch (NumberFormatException e) {
        throw new PqcaException("internal", "the library answered with a number out of range");
      }
    }
    throw new PqcaException("internal", "the library answered without the expected number");
  }
}

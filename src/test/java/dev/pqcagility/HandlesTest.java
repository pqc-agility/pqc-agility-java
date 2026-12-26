package dev.pqcagility;

import static dev.pqcagility.TestSupport.CORE;
import static dev.pqcagility.TestSupport.importKeys;
import static dev.pqcagility.TestSupport.reason;
import static dev.pqcagility.TestSupport.uuid7;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.jna.Memory;
import com.sun.jna.ptr.PointerByReference;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;

/** Handle lifetimes: use after close, double close, closing while calls run, foreign numbers. */
class HandlesTest {
  @Test
  void useAfterCloseAndDoubleClose() {
    Core core = new Core(CORE);
    core.close();
    core.close();
    reason("closed", () -> core.randomBytes(8));
  }

  @Test
  void tryWithResourcesCloses() {
    Core kept;
    try (Core core = new Core(CORE)) {
      kept = core;
      assertEquals(4, core.randomBytes(4).length);
    }
    reason("closed", () -> kept.randomBytes(4));
  }

  @Test
  void wrongKindAndInventedHandleNumbersAreRefusedByTheLibrary() {
    try (Core core = new Core(CORE)) {
      core.randomBytes(1);
      NativeLib.Api api = NativeLib.api();
      for (Object[] c : new Object[][] {{"engine", 1L, null}, {"core", 987654321L, "closed"}}) {
        PointerByReference resp = new PointerByReference();
        PointerByReference err = new PointerByReference();
        Memory op = NativeLib.cstr("operations");
        Memory req = NativeLib.cstr("{}");
        int code = c[0].equals("engine")
            ? api.pqca_engine_call((Long) c[1], op, req, resp, err)
            : api.pqca_core_call((Long) c[1], op, req, resp, err);
        assertNotEquals(0, code);
        NativeLib.take(resp.getValue());
        Object r = Json.readObject(NativeLib.take(err.getValue())).get("reason");
        if (c[2] != null) assertEquals(c[2], r);
        else assertTrue(List.of("invalid_handle", "closed").contains(r), String.valueOf(r));
      }
    }
  }

  @Test
  void freeingANullOrForeignPointerIsIgnored() {
    NativeLib.Api api = NativeLib.api();
    api.pqca_string_free(null);
    Memory foreign = new Memory(16);
    api.pqca_string_free(foreign); // not returned by the library: ignored, never passed to free()
    foreign.close();
  }

  @Test
  void closingWhileCallsRunRunningCallsFinishLaterCallsFailWithClosed() throws Exception {
    Core core = new Core(CORE);
    String keys = importKeys(core, "t");
    List<String> row = List.of(uuid7());
    Map<String, Object> v = core.protectField(keys, "t", "c", row, "x".getBytes(UTF_8), null, null);
    ExecutorService pool = Executors.newFixedThreadPool(8);
    try {
      List<Future<byte[]>> running = new ArrayList<>();
      for (int i = 0; i < 64; i++) running.add(pool.submit(() -> core.openField(keys, "t", "c", row, v, null)));
      core.close();
      for (Future<byte[]> f : running) {
        try {
          assertEquals("x", new String(f.get(), UTF_8));
        } catch (java.util.concurrent.ExecutionException e) {
          assertEquals("closed", ((PqcaException) e.getCause()).reason());
        }
      }
    } finally {
      pool.shutdown();
    }
    reason("closed", () -> core.call("operations", Map.of()));
  }

  @Test
  void manyThreadsShareOneCore() throws Exception {
    try (Core core = new Core(CORE)) {
      String keys = importKeys(core, "t");
      ExecutorService pool = Executors.newFixedThreadPool(8);
      try {
        List<Future<Boolean>> fs = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
          final int n = i;
          fs.add(pool.submit(() -> {
            List<String> row = List.of(uuid7());
            byte[] p = ("value-" + n).getBytes(UTF_8);
            Map<String, Object> v = core.protectField(keys, "t", "c", row, p, null, null);
            return java.util.Arrays.equals(p, core.openField(keys, "t", "c", row, v, null));
          }));
        }
        for (Future<Boolean> f : fs) assertTrue(f.get());
      } finally {
        pool.shutdown();
      }
    }
  }
}

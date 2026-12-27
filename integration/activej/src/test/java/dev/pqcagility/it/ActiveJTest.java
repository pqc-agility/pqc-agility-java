package dev.pqcagility.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.pqcagility.Core;
import io.activej.eventloop.Eventloop;
import io.activej.promise.Promise;
import io.activej.promise.Promises;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/** PQC Agility on ActiveJ's event loop: every call moved to a worker pool, the loop never blocked. */
class ActiveJTest {
  @Test
  void callsRunOffTheEventLoopAndTheLoopKeepsTicking() throws Exception {
    ExecutorService workers = Executors.newFixedThreadPool(4);
    try (Core core = new Core(Map.of("config_version", 1, "profile", "development"))) {
      Core.KeyPair keys = core.generateKey("ML-DSA-65");
      Eventloop eventloop = Eventloop.create();
      AtomicInteger valid = new AtomicInteger();
      AtomicLong worstGapNanos = new AtomicLong();
      AtomicLong last = new AtomicLong(System.nanoTime());
      boolean[] done = {false};
      Thread[] loopThread = new Thread[1];
      AtomicInteger onLoop = new AtomicInteger();

      eventloop.post(() -> {
        loopThread[0] = Thread.currentThread();
        // A tick every 5 ms measures how long the loop is ever kept busy.
        Runnable[] tick = new Runnable[1];
        tick[0] = () -> {
          long now = System.nanoTime();
          worstGapNanos.accumulateAndGet(now - last.getAndSet(now), Math::max);
          if (!done[0]) eventloop.delay(5, tick[0]);
        };
        eventloop.delay(5, tick[0]);

        List<Promise<Boolean>> all = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
          byte[] msg = ("message " + i).getBytes(StandardCharsets.UTF_8);
          all.add(Promise.ofBlocking(workers, () -> {
            if (Thread.currentThread() == loopThread[0]) onLoop.incrementAndGet();
            byte[] sig = core.sign("ML-DSA-65", keys.privateKey(), msg);
            return core.verify("ML-DSA-65", keys.publicKey(), msg, sig);
          }).whenResult(ok -> { if (ok) valid.incrementAndGet(); }));
        }
        Promises.all(all).whenComplete(() -> done[0] = true);
      });
      eventloop.run();

      assertEquals(200, valid.get());
      assertEquals(0, onLoop.get(), "no call ran on the event loop thread");
      assertTrue(worstGapNanos.get() < 250_000_000L, "the loop was blocked for " + worstGapNanos.get() / 1_000_000 + " ms");
    } finally {
      workers.shutdown();
    }
  }
}

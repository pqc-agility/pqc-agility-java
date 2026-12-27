package dev.pqcagility.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.pqcagility.Core;
import dev.pqcagility.PqcaException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;

/** PQC Agility in a Spring Boot application: one handle as a bean, virtual threads, shutdown. */
class SpringBootTest {
  /** Bounds how many native calls run at once: each holds its carrier thread for the whole call. */
  static final class Calls {
    final int max;
    final Semaphore permits;
    final AtomicInteger running = new AtomicInteger();
    final AtomicInteger most = new AtomicInteger();

    Calls(int max) {
      this.max = max;
      permits = new Semaphore(max);
    }

    <T> T run(Callable<T> c) throws Exception {
      permits.acquire();
      try {
        most.accumulateAndGet(running.incrementAndGet(), Math::max);
        return c.call();
      } finally {
        running.decrementAndGet();
        permits.release();
      }
    }
  }

  @SpringBootApplication(proxyBeanMethods = false)
  static class App {
    /** Spring calls close() on shutdown: Core is AutoCloseable. */
    @Bean
    Core core() {
      return new Core(Map.of("config_version", 1, "profile", "development"));
    }

    @Bean
    Calls calls() {
      return new Calls(Math.max(2, Runtime.getRuntime().availableProcessors()));
    }
  }

  @Test
  void aSharedHandleServesVirtualThreadsAndIsClosedOnShutdown() throws Exception {
    SpringApplication app = new SpringApplication(App.class);
    app.setDefaultProperties(Map.of("spring.threads.virtual.enabled", "true", "spring.main.banner-mode", "off"));
    Core core;
    Calls calls;
    try (ConfigurableApplicationContext ctx = app.run()) {
      core = ctx.getBean(Core.class);
      calls = ctx.getBean(Calls.class);
      Core.KeyPair keys = core.generateKey("ML-DSA-65");
      try (ExecutorService vt = Executors.newVirtualThreadPerTaskExecutor()) {
        List<Future<Boolean>> fs = new ArrayList<>();
        for (int i = 0; i < 500; i++) {
          byte[] msg = ("message " + i).getBytes(StandardCharsets.UTF_8);
          fs.add(vt.submit(() -> calls.run(() -> {
            byte[] sig = core.sign("ML-DSA-65", keys.privateKey(), msg);
            return core.verify("ML-DSA-65", keys.publicKey(), msg, sig);
          })));
        }
        for (Future<Boolean> f : fs) assertTrue(f.get());
      }
      assertTrue(calls.most.get() <= calls.max, "never more calls at once than permits");
    }
    Core closed = core;
    assertEquals("closed", assertThrows(PqcaException.class, () -> closed.digest("SHA-256", new byte[1])).reason());
  }
}

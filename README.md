# PQC Agility for Java

Post-quantum cryptographic agility for application data: protected fields, blind indexes, sealed
files, signed and encrypted messages between organizations, key rotation, retention-aware erasure
and a live CBOM. The Java package calls the Rust core through its C ABI (JNA), so it writes and
reads the same bytes as the Rust, Python, PHP and Node.js packages.

**Status:** beta, on [Maven Central](https://central.sonatype.com/artifact/dev.pqcagility/pqc-agility) as
`dev.pqcagility:pqc-agility:0.1.0-beta.12`: good for evaluation and prototypes, not for production
data yet. The API may change before 0.1.0.

* Specification: [pqc-agility/spec](https://github.com/pqc-agility/spec)
* Documentation: [pqcagility.dev](https://pqcagility.dev)

## Requirements

* Java 17 or later (tested on 17, 21 and 25).
* Linux (glibc or musl, x86-64 or arm64), macOS (Apple Silicon or Intel) or Windows x86-64.
* Thread stacks of at least 512 KiB for threads that call the package (the Java default is 1 MiB;
  the library needs up to 256 KiB in one call).
* On Java 22 and later, allow native access to avoid a warning (required in a future Java):
  `--enable-native-access=ALL-UNNAMED` on the class path, or `--enable-native-access=com.sun.jna`
  on the module path.

## The native library

The Rust core is a C library, one file per platform. It is found in this order:

1. `PQCA_LIBRARY` (environment) or `pqca.library` (system property): a path you choose.
2. The library in a native artifact on the class path. It is extracted to a new private temporary
   folder and loaded only if its SHA-256 matches the list built into the package.

On Maven Central, the native artifacts are
`dev.pqcagility:pqc-agility-native-<platform>`, one per platform: `linux-x64-gnu`,
`linux-x64-musl`, `linux-arm64-gnu`, `linux-arm64-musl`, `darwin-x64`, `darwin-arm64`,
`win32-x64`. Add the ones your servers run on, or `pqc-agility-native-all` (a POM that brings all
seven, about 40 MB). The release workflow (`.github/workflows/release.yml`) builds them from the
Rust release archives after checking their SHA-256 against `native.json`, and signs every file.

## A first example: the core, with keys you supply

```java
import dev.pqcagility.Core;
import java.util.Map;

try (Core core = new Core(Map.of("config_version", 1, "profile", "development"))) {
  Core.KeyPair keys = core.generateKey("ML-DSA-65");
  byte[] message = "hello".getBytes(java.nio.charset.StandardCharsets.UTF_8);
  byte[] signature = core.sign("ML-DSA-65", keys.privateKey(), message);
  boolean ok = core.verify("ML-DSA-65", keys.publicKey(), message, signature);
  System.out.println(ok ? "signature verified" : "signature NOT verified");
}
```

`Engine`, `Provisioning` and `Erasure` take a deployment configuration
([schema](https://github.com/pqc-agility/spec/blob/main/interfaces/schemas/deployment-config-v1.schema.json))
and read keys and policies from PostgreSQL and a secrets store. Credentials come from the
environment, never from the configuration.

Handles are safe to share between threads. Close them with `close()` or try-with-resources; calls
already running finish first, later calls fail with reason `closed`. A failed call throws
`PqcaException`, with a stable `reason()` such as `key_not_found` or `verification_failed`.

## Working examples

Complete programs in [`examples/`](examples/), run in CI against PostgreSQL 19 over TLS and shown in
the [guides](https://pqcagility.dev/docs/guides/): `fields`, `envelope`, `erasure`, `rotation`,
`messages`, `cbom`, `files` and `core`. `PQCA_LIBRARY=/path/to/libpqc_agility.so examples/run.sh` starts
PostgreSQL with TLS in a container, runs them, and removes the container (`RUNTIME=nerdctl` for
nerdctl).

## Frameworks and servers

* **Spring Boot:** one handle as a bean (it is `AutoCloseable`, so Spring closes it). With virtual threads, a native call holds its carrier thread for the whole call, so limit how many run at once.
* **ActiveJ, Vert.x, Netty:** never call on the event loop; use a worker pool (ActiveJ: `Promise.ofBlocking`).
* **Servlets and JSP:** open one handle in a `ServletContextListener` and close it in `contextDestroyed`; call it from servlets or services, not JSP pages. For redeploys without a restart, put this package and JNA in the server's shared library folder (Tomcat: `lib`), where no old copy stays (checked in CI): inside the WAR, each redeploy leaves the old application in memory, held by JNA's cleaner thread. Or restart on each deployment, as one container per application does.
* **Java 22 and later:** start the JVM with `--enable-native-access=ALL-UNNAMED`.

These are tested in [`integration`](integration/).

## Building

```sh
PQCA_LIBRARY=/path/to/libpqc_agility.so ./gradlew build
```

The `rust` submodule (the Rust repository at the matching release) supplies the C header and the
spec examples the tests check against.

**Conformance.** This package is the Java adapter for the C ABI ([interface contracts, Section 4.6](https://github.com/pqc-agility/spec/blob/main/interfaces/contracts.md#46-inbound-port-the-c-abi)), in three layers: loader, boundary and facades. Its tests run the spec's [`binding-requests-v1`](https://github.com/pqc-agility/spec/blob/main/conformance/bindings/binding-requests-v1.json) and, for its own JSON reader, [`json-text-v1`](https://github.com/pqc-agility/spec/blob/main/conformance/vectors/json-text-v1.json) from the `rust` submodule, so it refuses the same requests, with the same reasons and messages, as every other language package.

## License

Apache-2.0. See [LICENSE](LICENSE).

# Changelog

Changes that matter to applications using this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a beta may change behaviour: each entry
says what to check when you update. Changes in the Rust core itself are in its
[changelog](https://github.com/pqc-agility/pqc-agility-rust/blob/main/CHANGELOG.md).

## [Unreleased]

### Added

- `examples/`: the website's guide programs in Java (fields and search, the public-key
  envelope, erasure, messages between organizations, the live CBOM, files, and the algorithms
  on their own), run in CI against PostgreSQL 19 over TLS. `examples/run.sh` runs them on your
  machine.

## [0.1.0-beta.8] - 2026-12-27

First release on Maven Central, under `dev.pqcagility`, at the same version as the other language
packages.

- `Engine`, `Provisioning`, `Erasure` and `Core` over the Rust core's C library through JNA, for
  Java 17 and later; tested on Java 17, 21 and 25, on Linux (glibc and musl) and Windows.
- Tested in Spring Boot, ActiveJ, and servlet containers (Tomcat and Jetty), including redeploys.
- The Rust core's C library in one `pqc-agility-native-<platform>` JAR per platform, or all seven
  through `pqc-agility-native-all`; every file signed.
- Requests the package refuses before a call follow the C ABI contract (interface contracts,
  Section 4.6); tests run the shared suites `binding-requests-v1` and `json-text-v1`.
- With this package and JNA in the server's shared library folder (Tomcat: `lib`), a redeploy
  leaves no old web application in memory: the library, and with it JNA's cleaner thread, is loaded
  with the package's own class loader and protection domain. CI checks this on Tomcat.

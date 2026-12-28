# Changelog

Changes that matter to applications using this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a beta may change behaviour: each entry
says what to check when you update. Changes in the Rust core itself are in its
[changelog](https://github.com/pqc-agility/pqc-agility-rust/blob/main/CHANGELOG.md).

## [Unreleased]

### Changed
- **`Erasure.processDue` returns `List<Map<String, Object>>`** instead of `Object`: one map per
  erased label, with `request_id`, `org_id`, `data_subject_id` and `key_label`, as in Python and
  Node.js. Code that stored the result as `Object` still compiles; code compiled against an
  earlier beta must be recompiled.

### Added
- The PostgreSQL tests cover erasure end to end: a deferred erasure is kept on the last retained
  day and reported by `processDue` on the next.

## [0.1.0-beta.9] - 2026-12-28

### Changed (from the Rust core)
- **Public key fingerprints:** `publicKeys` gives each key's `fingerprint` (SHA-256, 64 lowercase hex
  characters); `importCounterpartyKeys` checks a key against a `fingerprint` given with it and refuses a mismatch
  with `fingerprint_mismatch`.
- **Clearer store errors:** a database failure inside a cryptographic operation names the
  application table and the SQLSTATE, for example `table wire_replay_guard in the application
  schema: undefined table (SQLSTATE 42P01)`. Cryptographic failures still give only their reason.
- **Versions as digit strings:** `key_version` and `row_version` may be given as a string of
  digits (`"7"`), as database drivers return `bigint` columns; anything else is still refused.

### Added

- `examples/`: the website's guide programs in Java (fields and search, the public-key
  envelope, erasure, key rotation, messages between organizations, the live CBOM, files, and the
  algorithms on their own), run in CI against PostgreSQL 19 over TLS. `examples/run.sh` runs them on your
  machine.

### Changed

- `Engine.rotateBatch`, `validateBatch` and `countSubjectValues` take the layout as a map, as
  the core expects (`{"kind": "inline", "table", "pk_columns", "fields"}` or
  `{"kind": "sidecar", "table"}`). In 0.1.0-beta.8 they took a `String`, which the core refused,
  so rotation could not run from Java: no working code needs changing.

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

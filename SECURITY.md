# Security Policy

## Supported versions

Fixes, security fixes included, go into the next release; older betas get no fix releases. A security advisory names the affected versions and the version that fixes the problem, and advises upgrading. See [stability and versioning](https://github.com/pqc-agility/spec/blob/main/docs/stability-and-versioning.md).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue, pull request, or discussion for a suspected
vulnerability. Include the affected method, the commit, the impact, and steps or a minimal test
that reproduces it. Reports are acknowledged as soon as possible, normally within seven days.

Issues in the Rust core or the C ABI belong to
[`pqc-agility-rust`](https://github.com/pqc-agility/pqc-agility-rust/security); a report sent here
is forwarded.

## Scope

In scope: the Java package (`src/main/java`): handling of plaintext and key material on the Java
side, the JNA declarations, loading and hash-checking the packaged library, the JSON reader and
writer, configuration and error handling, and anything that lets a caller bypass a check the C ABI
performs.

Out of scope: test material (fixed test passwords, the development secret store), and deployments
that disable documented safeguards.

## Security practices

* The package loads one native library through JNA; the declarations are checked against the C
  header by a test.
* A library from a native artifact is extracted to a new private temporary folder and loaded only
  if its SHA-256 matches the list built into the package.
* Strings the library returns are read once and released with `pqca_string_free`, which wipes
  them. Native request buffers built by the package are zeroed after each call.
* The JSON reader is strict: duplicate keys, lone surrogates, control characters, leading zeros and
  deep nesting are refused, as in the Rust core.
* Lengths read from sealed files are bounded before any arithmetic.
* Dependencies are exact versions, at least two weeks old when added, with SHA-256 checksums in
  `gradle/verification-metadata.xml`; the Gradle wrapper is pinned by its distribution's SHA-256.
* Java cannot wipe strings, and request JSON passes through a `String`: keep the lifetime of opened
  plaintext (`byte[]`, which you can clear) short.

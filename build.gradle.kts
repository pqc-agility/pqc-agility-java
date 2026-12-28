import java.security.MessageDigest

// PQC Agility for Java. Built with Java 17 bytecode (release 17); tested on Java 17, 21 and 25.

plugins {
  `java-library`
  `maven-publish`
  signing
}

repositories {
  mavenCentral()
}

dependencies {
  api("net.java.dev.jna:jna:5.19.1")

  testImplementation(platform("org.junit:junit-bom:6.1.3"))
  testImplementation("org.junit.jupiter:junit-jupiter")
  testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
  withSourcesJar()
  withJavadocJar()
}

tasks.withType<JavaCompile>().configureEach {
  options.release = 17
  options.encoding = "UTF-8"
  options.compilerArgs.addAll(listOf("-Xlint:all,-requires-automatic", "-Werror"))
}

tasks.withType<Javadoc>().configureEach {
  (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:all,-missing", true)
}

tasks.jar {
  manifest {
    attributes(
      "Implementation-Title" to "PQC Agility",
      "Implementation-Version" to project.version,
      "Enable-Native-Access" to "ALL-UNNAMED",
    )
  }
}

tasks.test {
  useJUnitPlatform()
  // The Rust repository (the `rust` submodule) for the header, operation lists and spec examples.
  systemProperty("pqca.rust", (System.getenv("PQCA_RUST_DIR") ?: file("rust").absolutePath))
  // Java 22 and later warn about native access without this; tests run on the class path.
  if (javaLauncher.get().metadata.languageVersion.asInt() >= 22) {
    jvmArgs("--enable-native-access=ALL-UNNAMED")
  }
  testLogging {
    events("failed", "skipped")
    exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
  }
  // The database tests run only with PQCA_TEST_PG_HOST and PQCA_TEST_PG_PORT set (a disposable
  // PostgreSQL loaded as in the Rust repository's postgres CI job). Each role gets its settings
  // under its own prefix, as an application would set them; the passwords are the fixed test-only
  // ones of rust/ci/postgres-test-users.sql.
  val pgHost = System.getenv("PQCA_TEST_PG_HOST") ?: ""
  val pgPort = System.getenv("PQCA_TEST_PG_PORT") ?: ""
  val pgCa = System.getenv("PQCA_TEST_PG_CA_FILE") ?: ""
  if (pgHost.isNotEmpty() && pgPort.isNotEmpty()) {
    for ((prefix, user, password) in listOf(
      Triple("PQCA_JAVA_POL", "pqca_pol", "pol-test-only"),
      Triple("PQCA_JAVA_PROV", "pqca_prov", "prov-test-only"),
      Triple("PQCA_JAVA_RT", "pqca_rt", "rt-test-only"),
      Triple("PQCA_JAVA_ERA", "pqca_erase", "erase-test-only"),
    )) {
      environment("${prefix}_HOST", pgHost)
      environment("${prefix}_PORT", pgPort)
      environment("${prefix}_DATABASE", "pqca")
      environment("${prefix}_USER", user)
      environment("${prefix}_PASSWORD", password)
      environment("${prefix}_ACTOR_ID", "0190f1a2-0000-7000-8000-000000000001")
      environment("${prefix}_APP_SCHEMA", "app_service_example")
      if (pgCa.isNotEmpty()) {
        environment("${prefix}_REQUIRE_TLS", "true")
        environment("${prefix}_CA_FILE", pgCa)
      } else {
        environment("${prefix}_REQUIRE_TLS", "false")
      }
    }
  }
}

// ---- Release: the main JAR, one JAR per platform with the Rust core's C library, and
// pqc-agility-native-all (a POM that depends on all seven). The release workflow downloads the
// Rust release archives, checks them against native.json, extracts the libraries into
// -Ppqca.nativeDir=<dir>/<platform>/<file>, and publishes into build/central-bundle (Maven layout,
// signed, with checksums), which it uploads to Maven Central. Without pqca.nativeDir, the main JAR
// carries no library hashes and finds the library through PQCA_LIBRARY only.

val platforms = mapOf( // release name to (artifact suffix, library file)
  "x86_64-linux-gnu" to ("linux-x64-gnu" to "libpqc_agility.so"),
  "x86_64-linux-musl" to ("linux-x64-musl" to "libpqc_agility.so"),
  "aarch64-linux-gnu" to ("linux-arm64-gnu" to "libpqc_agility.so"),
  "aarch64-linux-musl" to ("linux-arm64-musl" to "libpqc_agility.so"),
  "x86_64-macos" to ("darwin-x64" to "libpqc_agility.dylib"),
  "aarch64-macos" to ("darwin-arm64" to "libpqc_agility.dylib"),
  "x86_64-windows" to ("win32-x64" to "pqc_agility.dll"),
)
val nativeDir = providers.gradleProperty("pqca.nativeDir").map { file(it) }

// The libraries' SHA-256, in the main JAR: the loader refuses a library with another hash.
val nativeHashes = tasks.register("nativeHashes") {
  val out = layout.buildDirectory.dir("generated/native-hashes")
  inputs.dir(nativeDir).optional()
  outputs.dir(out)
  onlyIf { nativeDir.isPresent }
  doLast {
    val dir = nativeDir.get()
    val lines = platforms.toSortedMap().map { (plat, v) ->
      val f = dir.resolve(plat).resolve(v.second)
      require(f.isFile) { "missing ${f}" }
      val digest = MessageDigest.getInstance("SHA-256").digest(f.readBytes())
      plat + "=" + digest.joinToString("") { "%02x".format(it) }
    }
    val target = out.get().file("dev/pqcagility/native-libraries.properties").asFile
    target.parentFile.mkdirs()
    target.writeText("# SHA-256 of the Rust core's C library per platform, release " + project.version + "\n" + lines.joinToString("\n") + "\n")
  }
}
sourceSets.main { resources.srcDir(nativeHashes) }

// Sources and javadoc JARs for the native artifacts: Maven Central asks for both; these hold a note.
val nativeNote = layout.buildDirectory.file("generated/native-note/README.md")
val writeNativeNote = tasks.register("writeNativeNote") {
  outputs.file(nativeNote)
  doLast {
    nativeNote.get().asFile.apply { parentFile.mkdirs() }.writeText(
      "This artifact holds the PQC Agility Rust core's C library, built in\n" +
      "https://github.com/pqc-agility/pqc-agility-rust at release v" + project.version + ".\n" +
      "Its sources and documentation are there; the Java API is dev.pqcagility:pqc-agility.\n")
  }
}

publishing {
  repositories {
    maven {
      name = "bundle"
      url = uri(layout.buildDirectory.dir("central-bundle"))
    }
  }
  publications {
    fun MavenPom.common(title: String, text: String) {
      name.set(title)
      description.set(text)
      url.set("https://pqcagility.dev")
      licenses {
        license {
          name.set("Apache License, Version 2.0")
          url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
        }
      }
      developers {
        developer {
          id.set("raghuveer")
          name.set("Raghuveer Dendukuri")
          url.set("https://github.com/raghuveer")
        }
      }
      scm {
        connection.set("scm:git:https://github.com/pqc-agility/pqc-agility-java.git")
        developerConnection.set("scm:git:https://github.com/pqc-agility/pqc-agility-java.git")
        url.set("https://github.com/pqc-agility/pqc-agility-java")
      }
    }
    create<MavenPublication>("main") {
      artifactId = "pqc-agility"
      from(components["java"])
      pom.common("PQC Agility", "Cryptographic agility with post-quantum algorithms, over the PQC Agility Rust core")
    }
    if (nativeDir.isPresent) {
      for ((plat, v) in platforms) {
        val (suffix, file) = v
        val jar = tasks.register<Jar>("nativeJar-" + suffix) {
          archiveBaseName.set("pqc-agility-native-" + suffix)
          from(nativeDir.get().resolve(plat).resolve(file)) { into("dev/pqcagility/native/" + plat) }
          from(file("LICENSE"))
        }
        val notes = listOf("sources", "javadoc").map { kind ->
          tasks.register<Jar>("nativeJar-" + suffix + "-" + kind) {
            dependsOn(writeNativeNote)
            archiveBaseName.set("pqc-agility-native-" + suffix)
            archiveClassifier.set(kind)
            from(nativeNote)
          }
        }
        create<MavenPublication>("native-" + suffix) {
          artifactId = "pqc-agility-native-" + suffix
          artifact(jar)
          notes.forEach { artifact(it) }
          pom.common("PQC Agility native library, " + plat, "The PQC Agility Rust core's C library for " + plat)
        }
      }
      create<MavenPublication>("native-all") {
        artifactId = "pqc-agility-native-all"
        pom {
          packaging = "pom"
          common("PQC Agility native libraries, all platforms", "Depends on the PQC Agility C library for every supported platform")
          withXml {
            val deps = asNode().appendNode("dependencies")
            for ((suffix, _) in platforms.values) {
              deps.appendNode("dependency").apply {
                appendNode("groupId", project.group.toString())
                appendNode("artifactId", "pqc-agility-native-" + suffix)
                appendNode("version", project.version.toString())
                appendNode("scope", "runtime")
              }
            }
          }
        }
      }
    }
  }
}

// Signed only in the release workflow, with the key from the environment (never stored in files).
signing {
  val key = providers.environmentVariable("MAVEN_SIGNING_KEY")
  val password = providers.environmentVariable("MAVEN_SIGNING_PASSWORD")
  isRequired = key.isPresent
  if (key.isPresent) {
    useInMemoryPgpKeys(key.get(), password.orNull)
    sign(publishing.publications)
  }
}

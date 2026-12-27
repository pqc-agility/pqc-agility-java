// PQC Agility for Java. Built with Java 17 bytecode (release 17); tested on Java 17, 21 and 25.

plugins {
  `java-library`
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

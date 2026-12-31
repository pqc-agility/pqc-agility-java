// The guide programs: one file each, in this folder. Run one with examples/run.sh <name>.
import java.io.ByteArrayOutputStream

plugins { java }
repositories { mavenCentral() }
dependencies {
  implementation("dev.pqcagility:pqc-agility")
  // The rotation example writes and reads its own rows, as an application does (23 November 2026).
  runtimeOnly("org.postgresql:postgresql:42.7.15")
}
sourceSets { main { java { setSrcDirs(listOf(".")); include("*.java") } } }
tasks.withType<JavaCompile>().configureEach {
  options.release = 17
  options.encoding = "UTF-8"
  options.compilerArgs.addAll(listOf("-Xlint:all,-processing,-serial", "-Werror"))
}
val examples = mapOf(
  "sign" to "Sign", "fields" to "Fields", "envelope" to "Envelope", "erasure" to "ErasureExample", "messages" to "Messages",
  "rotation" to "Rotation", "cbom" to "Cbom", "files" to "FilesExample", "core" to "CoreExample",
)
for ((name, main) in examples) {
  tasks.register<JavaExec>(name) {
    group = "examples"
    mainClass = main
    classpath = sourceSets["main"].runtimeClasspath
    workingDir = projectDir
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    if (name == "rotation") jvmArgs("-Djdk.tls.client.protocols=TLSv1.3")
    doFirst { println("== $name") }
    if (name == "sign") { // the website's first program: what it prints is the check
      val out = ByteArrayOutputStream()
      standardOutput = out
      doLast {
        val printed = out.toString(Charsets.UTF_8).replace("\r", "")
        print(printed)
        check(printed == "true\nfalse\n") { "Sign printed something else" }
      }
    }
  }
}

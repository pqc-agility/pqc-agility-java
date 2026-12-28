// The guide programs: one file each, in this folder. Run one with examples/run.sh <name>.
plugins { java }
repositories { mavenCentral() }
dependencies { implementation("dev.pqcagility:pqc-agility") }
sourceSets { main { java { setSrcDirs(listOf(".")); include("*.java") } } }
tasks.withType<JavaCompile>().configureEach {
  options.release = 17
  options.encoding = "UTF-8"
  options.compilerArgs.addAll(listOf("-Xlint:all,-processing,-serial", "-Werror"))
}
val examples = mapOf(
  "fields" to "Fields", "envelope" to "Envelope", "erasure" to "ErasureExample", "messages" to "Messages",
  "cbom" to "Cbom", "files" to "FilesExample", "core" to "CoreExample",
)
for ((name, main) in examples) {
  tasks.register<JavaExec>(name) {
    group = "examples"
    mainClass = main
    classpath = sourceSets["main"].runtimeClasspath
    workingDir = projectDir
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    doFirst { println("== $name") }
  }
}

// Framework and deployment tests. A separate build, so the library itself gains no dependencies:
// the library comes from the build one folder up.
rootProject.name = "pqc-agility-integration"
includeBuild("..")
include("spring-boot", "activej", "servlet")

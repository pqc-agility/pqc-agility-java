#!/bin/sh
# Compiles and runs the first Java example in README.md exactly as written, against the JAR this
# build produced, and checks what it prints. Run after `./gradlew build` with PQCA_LIBRARY set.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
tmpdir=$work
trap 'rm -rf "$tmpdir"' EXIT

# The first ```java block: imports at the top, the rest inside main.
awk '/^```java$/ {inside = 1; next} inside && /^```$/ {exit} inside {print}' "$root/README.md" > "$work/snippet"
{
  grep '^import ' "$work/snippet"
  echo 'public class ReadmeExample {'
  echo '  public static void main(String[] args) throws Exception {'
  grep -v '^import ' "$work/snippet"
  echo '  }'
  echo '}'
} > "$work/ReadmeExample.java"

jar=$(ls "$root"/build/libs/pqc-agility-*.jar | grep -v -e sources -e javadoc | head -1)
jna=$(find "${GRADLE_USER_HOME:-$HOME/.gradle}" -name 'jna-5.19.1.jar' | head -1)
sep=:
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    # Windows: Java needs Windows paths, separated by ';'.
    sep=';'
    work=$(cygpath -m "$work"); jar=$(cygpath -m "$jar"); jna=$(cygpath -m "$jna") ;;
esac
cp="$jar$sep$jna"
javac -d "$work" -cp "$cp" "$work/ReadmeExample.java"
out=$(java --enable-native-access=ALL-UNNAMED -cp "$work$sep$cp" ReadmeExample 2>&1) || { echo "$out"; exit 1; }
echo "$out"
[ "$out" = "signature verified" ]

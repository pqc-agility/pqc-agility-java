#!/bin/sh
# Deploys the test web application in the Tomcat container image, calls it, redeploys it without
# restarting Tomcat, and calls it again. With SHARED=1, the JARs (pqc-agility, JNA) go in Tomcat's
# lib folder and the application is deployed without them; otherwise they are inside the WAR.
# REDEPLOYS (default 1) sets how many times; at the end the script prints how many JNA cleaner
# threads and web application class loaders are left after garbage collection. VIEW=plain answers
# without the JSP page (Tomcat itself keeps one old class loader after a servlet forwards to a JSP,
# with or without this package); MAX_LOADERS fails the run if more class loaders are left. Needs Docker or nerdctl, the WAR built by
# `gradle :servlet:war`, and the Rust core's Linux library in PQCA_LIBRARY_DIR.
#
#   PQCA_LIBRARY_DIR=/path/to/lib integration/deploy/tomcat.sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
docker=${DOCKER:-$(command -v docker || command -v nerdctl)}
image=tomcat:11.0.30-jdk21-temurin@sha256:7f8a0c39c6f4d3c9105b186ca8e80866c8d83db58353d67c135c7bcfca35148d
war=${PQCA_WAR:-$(ls "$here"/servlet/build/libs/*.war | head -1)}
name=pqca-java-tomcat
lib=${PQCA_LIBRARY_DIR:?set PQCA_LIBRARY_DIR to the folder with libpqc_agility.so}

"$docker" rm -f "$name" >/dev/null 2>&1 || true
shared=${SHARED:-0}
# With SHARED=1: unpack the WAR before Tomcat starts and move its JARs to Tomcat's lib folder.
start='exec catalina.sh run'
if [ "$shared" = 1 ]; then
  start='mkdir -p webapps/app && cd webapps/app && jar xf /opt/app.war && mv WEB-INF/lib/*.jar /usr/local/tomcat/lib/ && cd /usr/local/tomcat && exec catalina.sh run'
fi
"$docker" run -d --name "$name" -e PQCA_LIBRARY=/opt/pqca/libpqc_agility.so \
  -e JAVA_OPTS=--enable-native-access=ALL-UNNAMED \
  --mount "type=bind,source=$lib,target=/opt/pqca,readonly" \
  --mount "type=bind,source=$war,target=/opt/app.war,readonly" "$image" sh -c "$start" >/dev/null
trap '"$docker" rm -f "$name" >/dev/null 2>&1' EXIT

call() {
  for _ in $(seq 1 60); do
    out=$("$docker" exec "$name" curl -fsS "http://127.0.0.1:8080/app/sign?message=hello${VIEW:+&view=$VIEW}" 2>/dev/null) && break
    sleep 1
  done
  echo "$out"
  case "$out" in valid=true*) ;; *) "$docker" logs "$name" 2>&1 | tail -40; exit 1 ;; esac
}

if [ "$shared" = 1 ]; then
  echo "first deploy: $(call)"
  for i in $(seq 1 "${REDEPLOYS:-1}"); do
    # Redeploy: a changed web.xml makes Tomcat reload the application.
    "$docker" exec "$name" touch /usr/local/tomcat/webapps/app/WEB-INF/web.xml
    sleep 15
    echo "after redeploy $i: $(call)"
  done
else
  "$docker" exec "$name" cp /opt/app.war /usr/local/tomcat/webapps/app.war
  echo "first deploy: $(call)"
  for i in $(seq 1 "${REDEPLOYS:-1}"); do
    # Redeploy: remove the application and deploy it again, as a CI pipeline does.
    "$docker" exec "$name" rm /usr/local/tomcat/webapps/app.war
    for _ in $(seq 1 30); do "$docker" exec "$name" test -d /usr/local/tomcat/webapps/app 2>/dev/null || break; sleep 1; done
    "$docker" exec "$name" cp /opt/app.war /usr/local/tomcat/webapps/app.war
    sleep 3
    echo "after redeploy $i: $(call)"
  done
fi
if "$docker" logs "$name" 2>&1 | grep -E "UnsatisfiedLinkError|already loaded in another classloader"; then
  echo "native library problem after redeploy" >&2
  exit 1
fi
jcmd() { "$docker" exec "$name" sh -c "jcmd \$(pgrep -f catalina | head -1) $1"; }
for _ in 1 2 3; do jcmd GC.run >/dev/null; sleep 25; done
echo "JNA cleaner threads: $(jcmd Thread.print | grep -c '"JNA Cleaner"')"
loaders=$(jcmd GC.class_histogram | awk '/WebappClassLoader$/ {n += $2} END {print n + 0}')
echo "web application class loaders: $loaders"
if [ -n "${MAX_LOADERS:-}" ] && [ "$loaders" -gt "$MAX_LOADERS" ]; then
  echo "more than $MAX_LOADERS web application class loaders left after redeploys" >&2
  exit 1
fi
echo "ok"

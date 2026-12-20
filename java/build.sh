#!/usr/bin/env bash
# Build and test linearjeph-lof with plain javac (no Maven/Gradle). Needs JDK 17+.
#   ./build.sh                          compile main + tests, run tests
#   ./build.sh jar                      also write out/linearjeph-lof.jar
#   ./build.sh -cp servlet-api.jar      also compile the Servlet Filter adapter (src/adapters)
#   ./build.sh -cp servlet-api.jar:spring-web.jar
#                                       also compile the Spring OncePerRequestFilter adapter
# The classpath may instead come from the LOF_ADAPTER_CP environment variable. The adapters are NOT in the
# default build: they need jakarta.servlet (and spring-web for the Spring one), which this package never requires.
# With -cp, the adapter classes land in out/adapters and are added to the jar when "jar" is also given.
set -euo pipefail
cd "$(dirname "$0")"

ADAPTER_CP="${LOF_ADAPTER_CP:-}"
MAKE_JAR=0
while [ $# -gt 0 ]; do
  case "$1" in
    jar) MAKE_JAR=1 ;;
    -cp|--classpath|-classpath)
      shift
      [ $# -gt 0 ] || { echo "build.sh: -cp needs a value" >&2; exit 2; }
      ADAPTER_CP="$1" ;;
    *) echo "usage: ./build.sh [jar] [-cp <servlet-api.jar[:spring-web.jar]>]" >&2; exit 2 ;;
  esac
  shift
done

# has_class <classpath> <entry such as jakarta/servlet/Filter.class>
has_class() {
  local IFS=:
  local p
  for p in $1; do
    if [ -f "$p" ] && jar tf "$p" 2>/dev/null | grep -qx "$2"; then return 0; fi
    if [ -d "$p" ] && [ -f "$p/$2" ]; then return 0; fi
  done
  return 1
}

rm -rf out
mkdir -p out/main out/test
javac --release 17 -Xlint:all -Werror -d out/main $(find src/main/java -name '*.java')
javac --release 17 -Xlint:all,-serial -Werror -cp out/main -d out/test $(find src/test/java -name '*.java')

BUILT_ADAPTERS=0
if [ -n "$ADAPTER_CP" ]; then
  has_class "$ADAPTER_CP" jakarta/servlet/Filter.class || {
    echo "build.sh: jakarta/servlet/Filter.class not found in -cp; cannot compile the adapters" >&2
    exit 1
  }
  mkdir -p out/adapters
  ADAPTER_SRC="src/adapters/cc/linearjeph/lof/adapters/ServletBridge.java src/adapters/cc/linearjeph/lof/adapters/LofServletFilter.java"
  if has_class "$ADAPTER_CP" org/springframework/web/filter/OncePerRequestFilter.class; then
    ADAPTER_SRC="$ADAPTER_SRC src/adapters/cc/linearjeph/lof/adapters/LofSpringFilter.java"
    echo "adapters: servlet + spring"
  else
    echo "adapters: servlet only (spring-web not on -cp)"
  fi
  # shellcheck disable=SC2086
  javac --release 17 -Xlint:all,-classfile,-processing -Werror -cp "out/main:$ADAPTER_CP" -d out/adapters $ADAPTER_SRC
  BUILT_ADAPTERS=1
fi

# Keep the test copy of the vectors in sync with docs/lof/vectors.json when running inside the monorepo.
if [ -f ../../docs/lof/vectors.json ] && ! cmp -s ../../docs/lof/vectors.json src/test/resources/vectors.json; then
  echo "WARNING: src/test/resources/vectors.json differs from docs/lof/vectors.json; run: cp ../../docs/lof/vectors.json src/test/resources/vectors.json" >&2
fi
for f in vectors-v2.json vectors-v2-firewall.json; do
  if [ -f "../../docs/lof/$f" ] && ! cmp -s "../../docs/lof/$f" "src/test/resources/$f"; then
    echo "WARNING: src/test/resources/$f differs from docs/lof/$f; run: cp ../../docs/lof/$f src/test/resources/$f" >&2
  fi
done
java -cp out/main:out/test:src/test/resources cc.linearjeph.lof.TestRunner
if [ "$MAKE_JAR" = "1" ]; then
  jar --create --file out/linearjeph-lof.jar -C out/main .
  if [ "$BUILT_ADAPTERS" = "1" ]; then jar --update --file out/linearjeph-lof.jar -C out/adapters .; fi
  echo "wrote out/linearjeph-lof.jar"
fi

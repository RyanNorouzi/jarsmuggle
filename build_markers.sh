#!/usr/bin/env bash
# Compile two variants of the harmless Marker class: BENIGN and SMUGGLED.
# Output: build/benign/Marker.class and build/smuggled/Marker.class
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/benign build/smuggled build/tmp

for tag in BENIGN SMUGGLED; do
  sed "s/@@TAG@@/$tag/" src/Marker.java > build/tmp/Marker.java
  javac -d build/tmp build/tmp/Marker.java
  if [ "$tag" = BENIGN ]; then cp build/tmp/Marker.class build/benign/
  else cp build/tmp/Marker.class build/smuggled/; fi
done

echo "benign  : $(wc -c < build/benign/Marker.class) bytes"
echo "smuggled: $(wc -c < build/smuggled/Marker.class) bytes"
# Prove they really differ and really are class 'Marker'
grep -c BENIGN build/benign/Marker.class && grep -c SMUGGLED build/smuggled/Marker.class

#!/usr/bin/env bash
# Build markers + PoC jars, run every parser against each, write RESULTS.md.
set -uo pipefail
cd "$(dirname "$0")"

echo "== building markers =="; bash build_markers.sh
echo "== crafting PoC jars =="; python3 craft.py
echo "== compiling Java probe =="; javac -d build Probe.java

tagpy()  { python3 probe.py "$1" 2>/dev/null; }
tagjava(){ java -cp build Probe "$1" 2>/dev/null; }

extract_tag() { # $1 tool-cmd dir, reads build/x/Marker.class tag
  local d="$1"
  if [ -f "$d/Marker.class" ]; then
    if   grep -q SMUGGLED "$d/Marker.class"; then echo SMUGGLED
    elif grep -q BENIGN   "$d/Marker.class"; then echo BENIGN
    else echo "?"; fi
  else echo "none"; fi
}

R=RESULTS.md
{
  echo "# JarSmuggle results"
  echo
  echo "Generated $(date -u +%Y-%m-%dT%H:%MZ) on $(java -version 2>&1 | head -1 | tr -d '\"')."
  echo
  echo "Each cell is which marker variant that parser sees/runs for \`Marker.class\`."
  echo "**BENIGN** = what a scanner is tricked into approving. **SMUGGLED** = what the JVM runs."
  echo "A row where the JVM classloader column differs from a scanner column is an evasion path."
  echo
  echo "| PoC jar | python zipfile.read | JVM getEntry | **JVM classloader runs** | unzip extracts | 7z extracts | detector |"
  echo "|---|---|---|---|---|---|---|"
} > "$R"

for jar in poc/clean.jar poc/dup_entry.jar poc/name_mismatch.jar poc/prepend.jar; do
  [ -f "$jar" ] || continue
  name=$(basename "$jar")

  py=$(tagpy "$jar" | sed -n "s/.*read('Marker.class') -> //p"); py=${py:-err}
  jv=$(tagjava "$jar")
  getentry=$(sed -n "s/.*getEntry('Marker.class') -> //p" <<<"$jv"); getentry=${getentry:-err}
  runs=$(sed -n "s/.*Classloader loaded Marker -> //p" <<<"$jv"); runs=${runs:-ERROR}

  rm -rf /tmp/uz /tmp/sz; mkdir -p /tmp/uz /tmp/sz
  unzip -o -qq "$jar" -d /tmp/uz 2>/dev/null; uz=$(extract_tag /tmp/uz)
  7z x -y -o/tmp/sz "$jar" >/dev/null 2>&1;   sz=$(extract_tag /tmp/sz)

  if python3 detect.py "$jar" >/dev/null 2>&1; then det="clean"; else det="**DIVERGENT**"; fi

  echo "| \`$name\` | $py | $getentry | **$runs** | $uz | $sz | $det |" >> "$R"
done

echo "== detector over all PoCs =="; python3 detect.py poc/*.jar || true
echo
echo "Wrote $R:"; echo; cat "$R"

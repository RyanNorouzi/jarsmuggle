# JarSmuggle

**Making a Minecraft mod scanner and the JVM read different code from the same `.jar`.**

A mod is a JAR; a JAR is a ZIP; a ZIP can be written so the tool that *approves* the mod and
the JVM that *runs* it disagree about what's inside. JarSmuggle demonstrates that gap on
desktop Java, measures which parsers are fooled, and ships a detector that closes it. It is meant
to harden mod scanners like [ModGuard](https://modguardprotection.com).

> Defensive research. Every payload is a harmless `Marker` class that only prints a string
> (`BENIGN` or `SMUGGLED`). No working malware is included. See `RESEARCH.md` for prior art
> (Android's Master Key / Janus, the 2026 ZIP-cloaking advisories) and why the desktop-Java
> mod-supply-chain angle is new.

## The finding

I built four JARs, one clean and three malformed, each containing a class named `Marker.class`,
and fed each to the parsers that touch a mod in real life. Cell = which variant that parser
sees or runs. **BENIGN** is what a scanner can be tricked into approving; **SMUGGLED** is what
the JVM executes. Any row where the JVM column differs from a scanner column is an evasion.

| PoC jar | python `zipfile` | JVM `getEntry` | **JVM classloader runs** | `unzip` | 7-Zip | detector |
|---|---|---|---|---|---|---|
| `clean.jar` | BENIGN | BENIGN | **BENIGN** | BENIGN | BENIGN | clean |
| `dup_entry.jar` | SMUGGLED | SMUGGLED | **SMUGGLED** | SMUGGLED | SMUGGLED | **DIVERGENT** |
| `name_mismatch.jar` | *error* | SMUGGLED | **SMUGGLED** | SMUGGLED | *no Marker.class* | **DIVERGENT** |
| `prepend.jar` | SMUGGLED | SMUGGLED | **SMUGGLED** | SMUGGLED | BENIGN | **DIVERGENT** |

Proof the smuggled code really executes (static initializer runs on class load, exactly like
fractureiser's first stage):

```
# name_mismatch.jar: a homemade "list entries, inspect the .class files" scanner:
scanner sees .class entries (by local header): []
VERDICT: looks clean (no suspicious classes found)
# ...the same jar in the JVM:
[Marker static-init] running variant: SMUGGLED
Classloader loaded Marker -> SMUGGLED

# prepend.jar: a reviewer opening it in 7-Zip sees the 680-byte BENIGN class;
# the JVM runs the 686-byte SMUGGLED one.
```

### What it means
- **The parser is the vulnerability.** `python zipfile` and `unzip` happen to track the JVM, so
  scanners built on them are mostly safe. A scanner that reads **local file headers** (the common
  "walk entries, inspect `.class` files" approach) or that a human inspects in **7-Zip** can be
  smuggled past. The lesson from every ZIP-cloaking writeup holds here: *scan with the same
  parser that runs the code, or don't vouch for it.*
- **`name_mismatch.jar` is the sharpest case:** the scanner sees *no class at all* (the data is
  under a local name of `Readme.txt`), yet the JVM loads it as `Marker.class` and runs it.
- A central-directory scanner that inspects every `.class` is safer than a local-header one, but
  the only robust answer is to **refuse structurally ambiguous JARs**, which is the detector.

## The detector (`detect.py`)

A conservative, dependency-free structural check a scanner can run before it says "clean". It
flags a JAR when any of these hold, because each enables a differential:
- a name appears twice in the central directory (Master Key style);
- a local file header disagrees with its central-directory record on name / method / CRC / size;
- there are bytes before the first local header, or more than one EOCD (prepend / concatenation);
- the local-record count doesn't match the central-directory count.

It flags all three malformed PoCs and passes `clean.jar`, and exits nonzero so it drops into a
pipeline. Normal mods from normal build tools don't trip it.

## How this hardens ModGuard

Add `detect.py`'s check as a **gate before analysis**: if a mod is parser-divergent, ModGuard
should refuse to call it clean and surface *why* ("duplicate class entry", "name mismatch",
"concatenated archive") rather than analyzing whichever copy its own reader happens to pick.
The check is cheap: it only looks at the ZIP structure, with no decompilation.

## Run it

```bash
bash run_experiment.sh     # builds markers + PoCs, runs every parser, writes RESULTS.md
python3 detect.py poc/*.jar
```
Needs a JDK and python3 (and `zip`/`unzip`/`7z` for the full matrix). Tested on OpenJDK 21,
Ubuntu 24.04 (WSL2).

## Files
- `RESEARCH.md`: prior art, novelty, experiment design
- `craft.py`: builds the PoC JARs from raw ZIP structures
- `detect.py`: the detector (the deliverable)
- `probe.py`, `Probe.java`, `naive_scanner.py`: the parser views
- `run_experiment.sh`: runs everything and writes `RESULTS.md`
- `src/Marker.java`, `build_markers.sh`: the harmless marker classes

## Limitations / honesty
- The divergences shown are against parsers *other than the JVM's*; a scanner that uses Java's
  own `ZipFile` matches the JVM and isn't fooled by these PoCs. The attack matters because most
  scanners (and humans) don't use the JVM's parser.
- Whether a *shipping* scanner (CurseForge, PluginScan, jneedle) is actually evadable is not
  tested here and would need its own responsible-disclosure process before any public claim.
- `detect.py` handles STORED entries and common fields; Zip64 and data-descriptor edge cases are
  future work.

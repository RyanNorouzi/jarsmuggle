# JarSmuggle — JAR parser differentials in the Minecraft mod supply chain

**Author:** Ryan Norouzi · **Status:** research + proof-of-concept · **Started:** 2026-11-21

> Defensive security research. Every proof-of-concept here carries a *harmless marker*
> payload (a class that prints a string). The point is to show that two parsers **disagree**
> about a JAR's contents, not to build working malware. The deliverable is a **detector**
> that flags parser-divergent JARs, meant to harden mod scanners such as ModGuard.

## 1. The problem in one sentence

A Minecraft mod is a JAR, a JAR is a ZIP, and a ZIP can be written so that **the scanner
that approves it and the JVM that runs it read different bytes** — so malware rides past
a static scanner that believes the mod is clean.

## 2. Why this matters

Mod malware is a live threat. The 2023 **fractureiser** worm infected dozens of CurseForge /
Bukkit mods; its first stage was a static initializer appended to a mod's main class, which
runs the instant the JVM loads that class. Analysts noted the malware even *corrupted class
headers to defeat parsers*. The ecosystem's defense is static scanning: CurseForge decompiles
and analyzes every submitted JAR, community tools (PluginScan, jneedle, ModGuard) scan files,
and every one of them warns that obfuscation can evade them.

A parser differential defeats a scanner **without any obfuscation**. The malicious bytes are
in plain sight; the scanner simply never looks at the bytes the JVM will run.

## 3. Prior art (and where the novelty is)

The *mechanism* is well known — on **Android**, not on the desktop Java mod ecosystem:

| Attack | Year | Mechanism | Domain |
|---|---|---|---|
| Master Key (CVE-2013-4787) | 2013 | Duplicate ZIP entries: signature check reads one copy, Dalvik loads the other | Android APK |
| Janus (CVE-2017-13156) | 2017 | Bytes prepended before the ZIP: v1 signature ignores them, the file is a valid APK *and* DEX at once | Android APK |
| ZIP "cloaking" cluster | 2026 | Local file header vs central directory disagree on name/method/flags | Node.js, Rust `zip`, 7-Zip, others |

The 2026 cluster (e.g. the Rust `zip` crate's `ZipArchive` vs `ZipStreamReader` split,
RUSTSEC-2026-0548; Node.js PR #65016) shows the differential idea is active again, and the
recurring lesson from every writeup is: **"a scanner and an extractor must use the same
parser."**

**Gap / novelty:** nobody has published a systematic study of these differentials for
**desktop Java `java.util.zip` + Minecraft mod loaders (Forge/Fabric) + mod scanners**. The
JVM's own duplicate-entry behavior is not even clearly documented (JDK-8276123 hints that
`getEntry` returns the *second* duplicate, but it's version-dependent and worth measuring, not
citing). That is the contribution: measure the desktop-Java parser matrix empirically, show a
scanner-evasion path specific to the mod supply chain, and ship a detector.

## 4. Candidate divergences to test

1. **Duplicate entries** — two members named `com/evil/Mod.class`. Which copy does each parser
   return / extract / load? (Master Key, ported to desktop Java.)
2. **Local-vs-central name mismatch** — data stored under local name A, listed in the central
   directory as B. Scanners that read the central directory see B; streaming extractors see A.
3. **Prepended / appended data** — a valid JAR with junk before the first local header, or two
   concatenated ZIPs. Which central directory wins? (Janus family.)
4. **Compression-method / flag mismatch** between the two headers (the Node.js case).
5. **Data descriptor (bit-3) tricks** — sizes in the local header zeroed, real sizes only in
   the central directory, so a size-driven scanner reads the wrong byte range.

## 5. The parser matrix (what reads a mod JAR in the real world)

- **JVM / mod loader:** `java.util.zip.ZipFile` / `JarFile` (what actually runs the code).
- **Python `zipfile`:** used by many homemade scanners and CI checks.
- **Info-ZIP `unzip`:** command-line extraction, manual inspection.
- **7-Zip:** common manual inspection tool.
- **ModGuard's own reader:** the thing we ultimately want to harden.

For each PoC JAR we record, per parser: the entry names listed, and the bytes/marker returned
for the contested name. Any row where the JVM disagrees with a scanner is an evasion path.

## 6. Detector (the actual deliverable)

A checker that flags a JAR as *parser-divergent* — i.e., refuses to vouch for it — when any of:
- a name appears more than once in the central directory;
- a local file header's name/method/sizes disagree with its central directory record;
- there are bytes before the first local header or after the central directory that aren't
  accounted for;
- the central directory offset/count doesn't line up with the local headers.

This is a *conservative* check: real mods built by normal tools don't trip it, but every
differential above does. It's the "same parser for scan and run, or refuse" lesson turned into
code that ModGuard (or any scanner) can call before it says "clean."

## 7. Responsible-disclosure note

If the detector reveals that a *shipping* scanner (CurseForge, PluginScan, jneedle, …) can be
evaded, that's a real finding. It would be reported privately to that project first, with a
benign marker PoC, and only written up publicly after a fix — never with working malware.

## 8. Sources
- fractureiser investigation: https://github.com/fractureiser-investigation/fractureiser
- Master Key (saurik): https://www.saurik.com/masterkey1.html
- Janus (Guardsquare): https://www.guardsquare.com/blog/new-android-vulnerability-allows-attackers-to-modify-apps-without-affecting-their-signatures-guardsquare
- Rust zip cloaking: https://github.com/zip-rs/zip2/security/advisories/GHSA-m665-v7pm-7grj
- Node.js hardening PR: https://github.com/nodejs/node/pull/65016
- ZIP cloaking explainer: https://dev.to/sorrelthorncroft/zip-cloaking-shows-why-scanners-and-extractors-need-the-same-parser-4a97
- CurseForge mod approval: https://blog.curseforge.com/our-mod-approval-process/
- JDK-8276123 (getEntry duplicates): https://bugs.openjdk.org/browse/JDK-8276123

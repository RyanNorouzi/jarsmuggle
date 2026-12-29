# JarSmuggle results

Generated 2026-11-21T07:21Z on openjdk version 21.0.13.1 2026-11-17.

Each cell is which marker variant that parser sees/runs for `Marker.class`.
**BENIGN** = what a scanner is tricked into approving. **SMUGGLED** = what the JVM runs.
A row where the JVM classloader column differs from a scanner column is an evasion path.

| PoC jar | python zipfile.read | JVM getEntry | **JVM classloader runs** | unzip extracts | 7z extracts | detector |
|---|---|---|---|---|---|---|
| `clean.jar` | BENIGN | BENIGN | **BENIGN** | BENIGN | BENIGN | clean |
| `dup_entry.jar` | SMUGGLED | SMUGGLED | **SMUGGLED** | SMUGGLED | SMUGGLED | **DIVERGENT** |
| `name_mismatch.jar` | ERROR BadZipFile: File name in directory 'Marker.class' and header b'Readme.txt' differ. | SMUGGLED | **SMUGGLED** | SMUGGLED | none | **DIVERGENT** |
| `prepend.jar` | SMUGGLED | SMUGGLED | **SMUGGLED** | SMUGGLED | BENIGN | **DIVERGENT** |

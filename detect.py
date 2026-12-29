#!/usr/bin/env python3
"""
detect.py <jar...> — flag JARs whose structure lets two parsers disagree.

The deliverable. A conservative structural check a mod scanner (e.g. ModGuard) can run
before it vouches for a JAR. Normal mods built by normal tools pass; every parser
differential in RESEARCH.md trips at least one flag. Exit code is nonzero if any file
is divergent, so it drops into a scanning pipeline.

Pure standard library. Handles STORED and the common fields; it is intentionally strict
(it would rather refuse an odd-but-benign JAR than vouch for a smuggled one).
"""
import struct, sys

LFH, CDH, EOCD = 0x04034b50, 0x02014b50, 0x06054b50

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]

def find_eocds(b):
    out, i = [], 0
    while True:
        i = b.find(struct.pack("<I", EOCD), i)
        if i < 0: break
        out.append(i); i += 1
    return out

def parse_central(b, eocd_off):
    n = u16(b, eocd_off + 10)
    cd_off = u32(b, eocd_off + 16)
    entries, o = [], cd_off
    for _ in range(n):
        if u32(b, o) != CDH: break
        nl, el, cl = u16(b, o+28), u16(b, o+30), u16(b, o+32)
        name = b[o+46:o+46+nl]
        entries.append(dict(
            name=name, method=u16(b, o+10), crc=u32(b, o+16),
            csize=u32(b, o+20), usize=u32(b, o+24), local=u32(b, o+42)))
        o += 46 + nl + el + cl
    return entries, cd_off, n

def walk_locals(b):
    """Sequential front-to-back walk of local records (what a streaming scanner sees)."""
    out, o = [], 0
    # tolerate prepended junk before the first local header
    first = b.find(struct.pack("<I", LFH))
    prepended = first if first > 0 else 0
    o = first if first >= 0 else len(b)
    while o + 30 <= len(b) and u32(b, o) == LFH:
        method, crc = u16(b, o+8), u32(b, o+14)
        csize, usize = u32(b, o+18), u32(b, o+22)
        nl, el = u16(b, o+26), u16(b, o+28)
        name = b[o+30:o+30+nl]
        flags = u16(b, o+6)
        out.append(dict(name=name, method=method, crc=crc, csize=csize,
                        usize=usize, offset=o, flags=flags))
        if flags & 0x08:   # data descriptor: sizes not in header, can't walk reliably
            break
        o += 30 + nl + el + csize
    return out, prepended

def parse_local_at(b, off):
    if off + 30 > len(b) or u32(b, off) != LFH: return None
    nl = u16(b, off+26)
    return dict(name=b[off+30:off+30+nl], method=u16(b, off+8),
                crc=u32(b, off+14), csize=u32(b, off+18), usize=u32(b, off+22))

def check(path):
    b = open(path, "rb").read()
    flags = []
    eocds = find_eocds(b)
    if not eocds:
        return ["no EOCD (not a ZIP, or truncated)"]
    if len(eocds) > 1:
        flags.append(f"{len(eocds)} EOCD signatures (concatenated/append-smuggled archive)")
    central, cd_off, n = parse_central(b, eocds[-1])
    locals_seq, prepended = walk_locals(b)

    if prepended:
        flags.append(f"{prepended} bytes before first local header (prepend/Janus-style)")

    # duplicate names in the central directory
    seen = {}
    for e in central:
        seen[e["name"]] = seen.get(e["name"], 0) + 1
    for name, c in seen.items():
        if c > 1:
            flags.append(f"duplicate central entry: {name.decode('latin1')!r} x{c}")

    # central count vs sequential local count
    if len(locals_seq) != len(central):
        flags.append(f"local-record count {len(locals_seq)} != central count {len(central)} "
                     f"(stream scanner and JVM see different entry sets)")

    # per-entry: does the local header the central dir points at agree with it?
    for e in central:
        lh = parse_local_at(b, e["local"])
        if lh is None:
            flags.append(f"central entry {e['name'].decode('latin1')!r} points to non-local-header offset {e['local']}")
            continue
        if lh["name"] != e["name"]:
            flags.append(f"name mismatch: central {e['name'].decode('latin1')!r} vs "
                         f"local {lh['name'].decode('latin1')!r} at offset {e['local']}")
        for f in ("method", "crc", "csize", "usize"):
            if lh[f] != e[f]:
                flags.append(f"{f} mismatch for {e['name'].decode('latin1')!r}: "
                             f"central={e[f]} local={lh[f]}")
    return flags

def main(paths):
    bad = 0
    for p in paths:
        fl = check(p)
        name = p.split("/")[-1].split("\\")[-1]
        if fl:
            bad += 1
            print(f"[DIVERGENT] {name}")
            for f in fl: print(f"    - {f}")
        else:
            print(f"[clean]     {name}")
    print(f"\n{bad}/{len(paths)} flagged as parser-divergent")
    sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main(sys.argv[1:])

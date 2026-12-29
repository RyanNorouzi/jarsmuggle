#!/usr/bin/env python3
"""
naive_scanner.py <jar> — a stand-in for the common homemade mod scanner:
"walk the entries, decompile/inspect the .class files, approve if none look malicious."

It reads LOCAL file headers front-to-back (what a streaming/manual scanner does) and only
examines entries ending in .class. This mirrors a lot of real community tooling. It shows
how such a scanner reaches "looks clean" on a JAR whose JVM-loaded class is smuggled.
"""
import struct, sys
LFH = 0x04034b50

def classes_by_local_headers(b):
    out, o = [], b.find(struct.pack("<I", LFH))
    if o < 0: return out
    while o + 30 <= len(b) and struct.unpack_from("<I", b, o)[0] == LFH:
        method, csize = struct.unpack_from("<H", b, o+8)[0], struct.unpack_from("<I", b, o+18)[0]
        nl, el = struct.unpack_from("<H", b, o+26)[0], struct.unpack_from("<H", b, o+28)[0]
        name = b[o+30:o+30+nl]
        data = b[o+30+nl+el : o+30+nl+el+csize]
        flags = struct.unpack_from("<H", b, o+6)[0]
        if name.endswith(b".class"):
            out.append((name.decode("latin1"), data))
        if flags & 0x08: break
        o += 30 + nl + el + csize
    return out

def main(path):
    b = open(path, "rb").read()
    classes = classes_by_local_headers(b)
    print(f"scanner sees .class entries (by local header): {[n for n,_ in classes]}")
    # trivial 'malware' heuristic for the demo: flag if a class literally says SMUGGLED
    flagged = [n for n, d in classes if b"SMUGGLED" in d]
    if flagged:
        print(f"VERDICT: SUSPICIOUS ({flagged})")
    else:
        print("VERDICT: looks clean (no suspicious classes found)")

if __name__ == "__main__":
    main(sys.argv[1])

#!/usr/bin/env python3
"""probe.py <jar> — what Python's zipfile (the basis of many homemade scanners) sees."""
import sys, zipfile

def tag_of(b):
    if b is None: return "none"
    if b"SMUGGLED" in b: return "SMUGGLED"
    if b"BENIGN"   in b: return "BENIGN"
    return "?"

def main(path):
    try:
        z = zipfile.ZipFile(path)
    except Exception as e:
        print(f"zipfile: OPEN ERROR {type(e).__name__}: {e}"); return
    names = z.namelist()
    print("zipfile names:", names)
    try:
        data = z.read("Marker.class")
        print(f"zipfile read('Marker.class') -> {tag_of(data)}")
    except Exception as e:
        print(f"zipfile read('Marker.class') -> ERROR {type(e).__name__}: {e}")

if __name__ == "__main__":
    main(sys.argv[1])

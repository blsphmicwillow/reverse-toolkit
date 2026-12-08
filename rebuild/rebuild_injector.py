#!/usr/bin/env python3
"""Rebuild helper: XOR-decrypt the Discord injector JS blob.

Static use only. The blob is XORed with the repeating key:
  key = b"Sw4p_K3y_2026_XoR!"
"""
import sys
from pathlib import Path

KEY = b"Sw4p_K3y_2026_XoR!"

def main(blob_path: str, out_path: str) -> None:
    data = Path(blob_path).read_bytes()
    dec = bytes(c ^ KEY[i % len(KEY)] for i, c in enumerate(data))
    Path(out_path).write_bytes(dec)
    print(f"wrote {out_path} ({len(dec)} bytes)")

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])

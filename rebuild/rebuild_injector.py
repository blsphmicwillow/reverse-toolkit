#!/usr/bin/env python3
"""Reverse Toolkit (REA) helper: XOR decrypt an injector JS blob.

usage: rebuild_injector.py <blob_path> <out_path> [--key <key>]
"""

import sys
from pathlib import Path

DEFAULT_KEY = b"Sw4p_K3y_2026_XoR_!"


def main() -> None:
    args = sys.argv[1:]
    if len(args) < 2:
        print(__doc__)
        sys.exit(2)
    blob_path, out_path = args[0], args[1]
    key = DEFAULT_KEY
    if "--key" in args:
        key = args[args.index("--key") + 1].encode()
    data = Path(blob_path).read_bytes()
    dec = bytes(c ^ key[i % len(key)] for i, c in enumerate(data))
    Path(out_path).write_bytes(dec)
    print(f"wrote {out_path} ({len(dec)} bytes)")


if __name__ == "__main__":
    main()

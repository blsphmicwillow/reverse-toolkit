#!/usr/bin/env python3
"""Reverse Toolkit (REA) helper: decrypt a loader payload and parse its class container.

Static use only. Generic entry: feed any AES-GCM/GZIP loader blob.

usage: rebuild_vault.py <rbin_path> <out_dir> [--key-hex <hex>]
"""

import gzip, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_VK = bytes([197, 79, 35, 54, 169, 86, 73, 251, 222, 133, 51, 77, 29, 35, 222, 238,
                    127, 201, 97, 203, 11, 223, 202, 92, 1, 152, 230, 180, 136, 141, 45, 59])


def main() -> None:
    args = sys.argv[1:]
    if len(args) < 2:
        print(__doc__)
        sys.exit(2)
    rbin_path, out_dir = args[0], args[1]
    key_hex = "0000000000000000000000000000000000000000000000000000000000000000"
    if "--key-hex" in args:
        key_hex = args[args.index("--key-hex") + 1]
    key = bytes.fromhex(key_hex)
    data = open(rbin_path, "rb").read()
    iv, ct = data[:12], data[12:]
    pt = AESGCM(key=key).decrypt(nonce=iv, data=ct, associated_data=b"")
    gz = gzip.decompress(pt)
    b = gz
    L = len(b)
    classes = {}
    nl = int.from_bytes(b[0:2], "big") & 0xFFFF
    name0 = b[2:2 + nl].decode("utf-8", "replace")
    clen0 = int.from_bytes(b[28:32], "big")
    classes[name0] = bytes(b[32:32 + clen0])
    pos = 32 + clen0
    while pos < L:
        nl = int.from_bytes(b[pos:pos + 2], "big") & 0xFFFF
        name = b[pos + 2:pos + 2 + nl].decode("utf-8", "replace")
        pos += 2 + nl
        clen = int.from_bytes(b[pos:pos + 4], "big")
        pos += 4
        classes[name] = bytes(b[pos:pos + clen])
        pos += clen
    os.makedirs(out_dir, exist_ok=True)
    for i, (name, cls) in enumerate(sorted(classes.items())):
        fn = name.replace("/", "_").replace("$", "_D_")
        with open(os.path.join(out_dir, f"{i:02d}_{fn}.class"), "wb") as f:
            f.write(cls)
    print(f"extracted {len(classes)} classes to {out_dir}")


if __name__ == "__main__":
    main()

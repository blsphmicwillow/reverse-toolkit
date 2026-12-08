#!/usr/bin/env python3
"""Rebuild helper: decrypt META-INF/m/r.bin from EgeberkCraft.jar and dump the
inner class container the way VaultBoot does (AES-GCM + GZIP + u16/u32 parse).

Static use only. Do not run the produced classes.
"""
import gzip, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VK = bytes([197, 79, 35, 54, 169, 86, 73, 251, 222, 133, 51, 77, 29, 35, 222, 238,
           127, 201, 97, 203, 11, 223, 202, 92, 1, 152, 230, 180, 136, 141, 45, 59])

def main(rbin_path: str, out_dir: str) -> None:
    data = open(rbin_path, 'rb').read()
    iv, ct = data[:12], data[12:]
    pt = AESGCM(key=VK).decrypt(nonce=iv, data=ct, associated_data=b'')
    gz = gzip.decompress(pt)
    b = gz
    L = len(b)

    classes = {}
    # entry 0: u16 namelen + name, then u32 classLen, then class bytes
    # (first class: name len 12, name "ipXbvnlzAGCN", classLen = 273015, magic at +32)
    nl = int.from_bytes(b[0:2], 'big') & 0xFFFF
    name0 = b[2:2 + nl].decode('utf-8', 'replace')
    clen0 = int.from_bytes(b[28:32], 'big')
    classes[name0] = bytes(b[32:32 + clen0])
    pos = 32 + clen0

    # subsequent entries: u16 namelen + name, u32 classLen, class bytes
    while pos < L:
        nl = int.from_bytes(b[pos:pos + 2], 'big') & 0xFFFF
        name = b[pos + 2:pos + 2 + nl].decode('utf-8', 'replace')
        pos += 2 + nl
        clen = int.from_bytes(b[pos:pos + 4], 'big'); pos += 4
        classes[name] = bytes(b[pos:pos + clen]); pos += clen

    os.makedirs(out_dir, exist_ok=True)
    for i, (name, cls) in enumerate(sorted(classes.items())):
        fn = name.replace('/', '_').replace('$', '_D_')
        with open(os.path.join(out_dir, f"{i:02d}_{fn}.class"), 'wb') as f:
            f.write(cls)
    print(f"extracted {len(classes)} classes to {out_dir}")

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])

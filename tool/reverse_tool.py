#!/usr/bin/env python3
"""Reverse Toolkit (REA) — automatic reverse engineering app.

Usage:
  python3 tool/reverse_tool.py <input_file> <out_dir> --key-hex <hex> [--injector-blob <path>]

What it does:
  - computes file hashes (md5, sha1, sha256)
  - decrypts loader blob (AES-GCM + GZIP) if it looks like one
  - parses class container and dumps classes
  - writes a report (JSON + Markdown) with hashes and findings

Static use only. Do not execute.
"""
import argparse, gzip, hashlib, json, os, sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_VK = bytes([197, 79, 35, 54, 169, 86, 73, 251, 222, 133, 51, 77, 29, 35, 222, 238,
                    127, 201, 97, 203, 11, 223, 202, 92, 1, 152, 230, 180, 136, 141, 45, 59])

def main() -> None:
    ap = argparse.ArgumentParser(description="Reverse Toolkit (REA) — automatic static reverse engineering")
    ap.add_argument("input_file")
    ap.add_argument("out_dir")
    ap.add_argument("--key-hex", default=DEFAULT_VK.hex())
    ap.add_argument("--injector-blob", default=None)
    args = ap.parse_args()
    p = Path(args.input_file)
    data = p.read_bytes()
    report = {
        "input": str(p),
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    key = bytes.fromhex(args.key_hex)
    try:
        pt = AESGCM(key=key).decrypt(nonce=data[:12], data=data[12:], associated_data=b'')
        gz = gzip.decompress(pt)
        b = gz
        L = len(b)
        classes = {}
        nl = int.from_bytes(b[0:2], 'big') & 0xFFFF
        name0 = b[2:2 + nl].decode('utf-8', 'replace')
        clen0 = int.from_bytes(b[28:32], 'big')
        classes[name0] = bytes(b[32:32 + clen0])
        pos = 32 + clen0
        while pos < L:
            nl = int.from_bytes(b[pos:pos + 2], 'big') & 0xFFFF
            name = b[pos + 2:pos + 2 + nl].decode('utf-8', 'replace')
            pos += 2 + nl
            clen = int.from_bytes(b[pos:pos + 4], 'big'); pos += 4
            classes[name] = bytes(b[pos:pos + clen]); pos += clen
        report["decryptable"] = True
        report["classes"] = sorted(classes)
        out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
        for i, (n, c) in enumerate(sorted(classes.items())):
            (out / f"{i:02d}_{n.replace('/', '_').replace('$', '_D_')}.class").write_bytes(c)
    except Exception as e:
        report["decryptable"] = False
        report["error"] = str(e)
    rp = Path(args.out_dir) / "REA_REPORT.json"
    rp.write_text(json.dumps(report, indent=2))
    mp = Path(args.out_dir) / "REA_REPORT.md"
    lines = [f"# Reverse Toolkit Report", f"- input: {p}", f"- size: {len(data)}", f"- md5: {report['md5']}",
             f"- sha1: {report['sha1']}", f"- sha256: {report['sha256']}",
             f"- decryptable: {report.get('decryptable', False)}"]
    if report.get("decryptable"):
        lines.append("- classes: " + ", ".join(report.get("classes", [])))
    mp.write_text("\n".join(lines) + "\n")
    print(json.dumps(report))

if __name__ == '__main__':
    main()

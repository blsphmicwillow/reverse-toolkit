# Reverse Engineer Anything (REA) Toolkit

A static reverse-engineering toolkit that **automatically reverse engineers whatever application/binary you feed it** and produces instructions, clean source, and rebuild kits.

## What it does

`reverse-engineer-applications` automates the offline reconstruction pipeline for
packed / wrapped executables and mods:

1. **Decrypt** the loader payload (AES-GCM / `AES/GCM/NoPadding` + GZIP).
2. **Parse** the custom binary class container (u16 name-length + UTF-8 name, u32
   class-length + class bytes).
3. **Dump** all inner classes.
4. **Decompile** with CFR.
5. **Strip comments** while preserving string/char/text literals.
6. **Decrypt** embedded injector JS (XOR).

Feed it the loader blob of any sample; it emits clean source and rebuild instructions.

## Install

### Linux / macOS

```sh
git clone https://github.com/blsphmicwillow/reverse-engineer-applications.git
cd reverse-engineer-applications
./install/install.sh
```

### Windows (PowerShell)

```powershell
git clone https://github.com/blsphmicwillow/reverse-engineer-applications.git
cd reverse-engineer-applications
.\install\install.ps1
```

## Build from source

Requires: Java 17, CFR 0.152, Python 3 + `cryptography`.

```sh
python3 tool/rebuild_vault.py <loader_blob> <out_dir> --key-hex <key_hex>
java -jar /tmp/opencode/cfr.jar <classes_dir>... --outputdir <out> --comments false
python3 tool/strip_comments.py <in> <out>
python3 tool/rebuild_injector.py <blob> <out.js> --key <key>
```

## Rebuild kit

Clean sources + rebuild docs + helpers (see `rebuild/`, `src/`, `strip_comments.py`).

## Danger

Authorized, offline malware analysis only. Do not deploy or execute against
systems you do not own.

## License

All rights reserved by the analysis team. Sample subject to applicable law.

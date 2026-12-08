# Reverse Toolkit

Reverse Engineer Anything (REA) is an application that automatically reverse engineers whatever app or binary you feed it, then gives you hashes and full info, plus clean source and rebuild instructions.

## What it does

- Input: any file (packed or wrapped binary, mod jar payload, etc.)
- Automatic pipeline:
  1. Compute hashes (md5, sha1, sha256)
  2. Decrypt loader blob (AES-GCM, GZIP)
  3. Parse class container, dump classes
  4. Decompile (CFR) and strip comments
  5. Decrypt injector JS (XOR)
  6. Emit REA_REPORT.json and REA_REPORT.md with hashes and findings
- Output: clean sources, rebuild scripts, RE report.

## Install

### Linux / macOS

```sh
git clone https://github.com/blsphmicwillow/reverse-toolkit.git
cd reverse-toolkit
./install/install.sh
```

### Windows (PowerShell)

```powershell
git clone https://github.com/blsphmicwillow/reverse-toolkit.git
cd reverse-toolkit
.\install\install.ps1
```

## Build from source

Requires: Java 17, CFR 0.152, Python 3 with the cryptography package.

```sh
python3 tool/rebuild_vault.py <loader_blob> <out_dir> --key-hex <key_hex>
java -jar <cfr.jar> <classes_dir> --outputdir <out> --comments false
python3 tool/strip_comments.py <in> <out>
python3 tool/rebuild_injector.py <blob> <out.js> --key <key>
```

## Usage

```sh
python3 tool/reverse_tool.py <app_or_blob> <out_dir> --key-hex <key_hex>
```

Example:

```sh
python3 tool/reverse_tool.py /tmp/ecraft/x/META-INF/m/r.bin /tmp/ecraft/out --key-hex <vk_hex>
```

## Automatic Ghidra setup

The toolkit automates: decrypt, parse, dump, decompile, strip comments, extract injector. Ghidra integration uses the automatic Ghidra headless setup helper in tool/ghidra_setup.sh.

## Rebuild kit

- src/ clean sources
- rebuild/ scripts and docs
- tool/ reverse_tool, rebuild_vault, rebuild_injector, strip_comments, ghidra_setup
- install/ cross-platform installers

## Danger

Authorized offline research only. Do not deploy or execute against systems you do not own.

## License

All rights reserved by the analysis team. Sample subject to applicable law.

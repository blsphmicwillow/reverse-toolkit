# Reverse Toolkit

**Reverse Engineer Anything (REA)** — an application that automatically reverse engineers whatever app/binary you feed it and gives you hash + full info, plus clean source and rebuild instructions.

## What it does

- **Input:** any file (packed / wrapped binary, mod jar payload, etc.)
- **Automatic pipeline:**
  1. Compute hashes (md5, sha1, sha256)
  2. Decrypt loader blob (AES-GCM / GZIP) if applicable
  3. Parse class container, dump classes
  4. Decompile (CFR) + strip comments
  5. Decrypt injector JS (XOR)
  6. Emit `REA_REPORT.json` / `REA_REPORT.md` with hashes and findings
- **Output:** clean sources, rebuild scripts, RE report.

## Install

```sh
git clone https://github.com/blsphmicwillow/reverse-toolkit.git
cd reverse-toolkit
./install/install.sh
```

```powershell
git clone https://github.com/blsphmicwillow/reverse-toolkit.git
cd reverse-toolkit
.\install\install.ps1
```

## Usage (app)

```sh
python3 tool/reverse_tool.py <app_or_blob> <out_dir> --key-hex <key_hex>
```

Example:
```sh
python3 tool/reverse_tool.py /tmp/ecraft/x/META-INF/m/r.bin /tmp/ecraft/out --key-hex <vk_hex>
```

## Automatic Ghidra setup

The toolkit automates: decrypt → parse → dump → CFR decompile → comment strip → injector extract. Ghidra integration: point Ghidra at the dumped classes (`*.class`) and run CFR-equivalent decompilation; the toolkit's `rebuild/` + `tool/` scripts cover the static chain.

## Rebuild kit

- `src/` — clean sources
- `rebuild/` — scripts + docs
- `tool/` — `reverse_tool.py`, `rebuild_vault.py`, `rebuild_injector.py`, `strip_comments.py`
- `install/` — cross-platform installers

## Danger

Authorized offline research only. Do not execute or deploy.

## License

All rights reserved by the analysis team.

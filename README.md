# EgeberkCraft Rebuild Tool

Static reverse-engineering toolkit for the malicious Minecraft mod payload
**`EgeberkCraft`** (Fabric/Forge wrapper that embeds a Discord token-stealer + RAT).

## What it does

`EgeberkCraft Rebuild Tool` automates the offline reconstruction of the
EgeberkCraft malware chain, as performed during the analysis of
`EgeberkCraft.zip`:

1. **Decrypt** the loader payload `META-INF/m/r.bin` (AES-GCM / `AES/GCM/NoPadding`,
   key from `VaultBoot.VK`) and decompress with GZIP.
2. **Parse** the custom binary class container (u16 name-length + UTF-8 name, u32
   class-length + class bytes) exactly like `VaultBoot.ensureLoaded()` /
   `defineAllClasses()`.
3. **Dump** all inner classes (main + `$n` + nested) to a flat class directory.
4. **Decompile** the dumped classes with CFR.
5. **Strip comments** from the CFR output while preserving string/char/text literals.
6. **Decrypt** the embedded Discord injector JS (XOR, repeating key `Sw4p_K3y_2026_XoR!`).

The tool is a set of reproducible, static-analysis helpers. It does **not**
execute any malware.

## Install

### Linux / macOS

```sh
git clone https://github.com/<OWNER>/ecraft-rebuild.git
cd ecraft-rebuild
./install/install.sh
```

### Windows (PowerShell)

```powershell
git clone https://github.com/<OWNER>/ecraft-rebuild.git
cd ecraft-rebuild
.\install\install.ps1
```

The install scripts verify/install the required static-analysis prerequisites:
Java 17, CFR, and Python 3 with the `cryptography` package.

## Build from source

Requires: Go or Rust or Node (implementation language choice), Java 17, CFR 0.152,
Python 3 + `cryptography`.

```sh
# 1. extract sample
unzip -o /home/willow/Downloads/EgeberkCraft.zip -d /tmp/ecraft

# 2. extract payload entry
unzip -o /tmp/ecraft/overrides/mods/EgeberkCraft.jar 'META-INF/m/*' -d /tmp/ecraft/x

# 3. decrypt + dump classes
python3 rebuild/rebuild_vault.py /tmp/ecraft/x/META-INF/m/r.bin /tmp/ecraft/rebuilt_classes

# 4. decompile
jar cf /tmp/ecraft/rebuilt.jar -C /tmp/ecraft/rebuilt_classes .
java -jar /tmp/opencode/cfr.jar /tmp/ecraft/rebuilt.jar --outputdir /tmp/ecraft/rebuilt_src --comments false

# 5. strip comments
python3 strip_comments.py <cfr_out> <clean_out>

# 6. decrypt injector
python3 rebuild/rebuild_injector.py <blob> <out.js>
```

## Rebuild kit

The kit includes the clean (comment-free) reconstructed sources:

- `src/ipXbvnlzAGCN.clean.java`
- `src/VaultBoot_clean.java`
- `src/SwapFabricMod_clean.java`
- `src/SwapForgeMod_clean.java`

and the rebuild documentation/scripts:

- `rebuild/README-REBUILD.md`
- `rebuild/rebuild_vault.py`
- `rebuild/rebuild_injector.py`

## Danger

This tool is for **authorized, offline malware analysis and research only**. Do not
deploy, execute, or use it against systems you do not own. The embedded payload is
malware; the AES-GCM key material and XOR keys are included in the helpers.

## License

All rights reserved by the analysis team. Sample subject to applicable law.

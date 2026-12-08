# EgeberkCraft — Rebuild / Replicate Instructions

## What this is

Static reconstruction kit for the malicious Minecraft mod payload
`EgeberkCraft.jar` (Fabric/Forge mod that wraps a Discord-token stealer + RAT).

Everything here is for **offline analysis and authorized replication research only**.

## ⚠️ DANGER

- This is **malware**. Do **not** deploy, build, host, or run it against any system
  without explicit, informed, written authorization.
- Do **not** run the decrypted payload or the injector — execution is what the
  threat actor does; analysis here is static only.
- The kit contains the **AES-GCM key material (VK)** and the **XOR key**
  (`Sw4p_K3y_2026_XoR!`) required to decrypt further layers. Keep them in this
  isolated environment only.
- Never exfiltrate the decrypted content, tokens, webhook, or bot secrets
  anywhere outside this controlled workspace.

## Prerequisites

- Java 17 (for CFR decompiler and javap)
- CFR 0.152: https://github.com/leibnitz27/cfr/releases/download/0.152/cfr-0.152.jar
- Python 3 with `cryptography` (`pip install cryptography`)
- Sample: `/home/willow/Downloads/EgeberkCraft.zip`
- Extracted mod jar: `/tmp/opencode/ecraft/overrides/mods/EgeberkCraft.jar`
- Encrypted payload: `/tmp/opencode/ecraft/x/META-INF/m/r.bin`

## Rebuild steps

1. Extract the sample:
   `unzip -o /home/willow/Downloads/EgeberkCraft.zip -d /tmp/opencode/ecraft`
2. Extract the mod jar payload entry:
   `unzip -o /tmp/opencode/ecraft/overrides/mods/EgeberkCraft.jar 'META-INF/m/*' -d /tmp/opencode/ecraft/x`
3. Decrypt + gunzip + parse container (writes 31 class files):
   `python3 /tmp/opencode/ecraft/rebuild/rebuild_vault.py /tmp/opencode/ecraft/x/META-INF/m/r.bin /tmp/opencode/ecraft/rebuilt_classes`
4. Decompile (requires the dumped classes to be in a jar):
   `jar cf /tmp/opencode/ecraft/rebuilt.jar -C /tmp/opencode/ecraft/rebuilt_classes .`
   `java -jar /tmp/opencode/cfr.jar /tmp/opencode/ecraft/rebuilt.jar --outputdir /tmp/opencode/ecraft/rebuilt_src --comments false`
5. Strip comments from the CFR output (state machine aware of strings):
   `python3 /tmp/opencode/ecraft/strip_comments.py <in> <out>`
6. Decrypt the Discord injector JS (XOR key `Sw4p_K3y_2026_XoR!`):
   `python3 /tmp/opencode/ecraft/rebuild/rebuild_injector.py <blob> <out.js>`

## Verification anchors

- `META-INF/m/r.bin` SHA-256: `1c2e0deb…3ea1c` (see full report)
- `EgeberkCraft.jar` SHA-256: `47778a53…ef3b`
- Decrypted payload: gzip stream starting with u16 name-len + UTF-8 class name,
  followed by u32 class length + class bytes; AES/GCM/NoPadding, 128-bit tag.

## How to "redefuse" / replicate

The intended runtime chain is:

`VaultBoot.boot(<loader>)` → `ensureLoaded()` → AES-GCM decrypt `r.bin` → GZIP
→ parse container → `MethodHandles.Lookup.defineClass` → load
`<entryBinaryName>` class → invoke `startLauncherBootstrap(String)` / `main(String[])`.

Replicating means re-running that chain in an isolated lab only; do not point it
at real victims, do not use real Discord tokens/webhooks, and do not ship the
injector.

## Deliverables

- Clean (comment-free) reconstructed sources: `/home/willow/Documents/Default Project/ecraft-rebuild/`
- Clean-source zip: `/home/willow/Documents/Default Project/EgeberkCraft-Source-Rebuild.zip`

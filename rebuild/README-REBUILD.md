# Reverse Toolkit (REA) - Rebuild / Replicate Instructions

Static reconstruction kit for packed or wrapped executables and mods.

## What this is

Given a loader blob (META-INF/m/r.bin style AES-GCM and GZIP payload), this kit:

1. decrypts with AES-GCM (AES/GCM/NoPadding)
2. decompresses with GZIP
3. parses the class container (u16 name-length + UTF-8 name, u32 class-length + class bytes)
4. dumps classes, decompiles with CFR, strips comments, decrypts injector JS.

## DANGER

Offline research and authorized replication only. Do not deploy or execute against systems you do not own.

## Prerequisites

- Java 17, CFR 0.152, Python 3 with the cryptography package.

## Usage

```sh
python3 tool/rebuild_vault.py <loader_blob> <out_dir> --key-hex <key_hex>
java -jar <cfr.jar> <classes_dir> --outputdir <out> --comments false
python3 tool/strip_comments.py <in> <out>
python3 tool/rebuild_injector.py <blob> <out.js> --key <key>
```

## EgeberkCraft worked example

Sample: /home/willow/Downloads/EgeberkCraft.zip
Payload: /tmp/ecraft/x/META-INF/m/r.bin
Key: VK hex from VaultBoot static initializer.

## How to redefuse / replicate

Runtime chain: boot() -> decrypt -> defineClass -> invoke startLauncherBootstrap / main.

## Deliverables

- Clean (comment-free) reconstructed sources: src/
- Rebuild scripts: rebuild/, tool/
- Comment stripper: strip_comments.py
- Install: install/

# Reverse Toolkit handoff

Read this first after a context reset. It is the permanent state of the port, the live dev loop,
and the next queue. Update it after every batch.

## Repo and build

- Repo: `/home/willow/reverse-toolkit`, branch `main`, crate in `app/`.
- Push: `git push origin main`; the release workflow runs on `v*` tags.
- Build: `cd app && cargo build`.
- Test: `cargo test -- --skip analyzes_own_binary` (the skipped test takes over two minutes).
- This machine's rustup proxy is broken (`cargo` reports an unknown proxy name). Use the direct
  toolchain:

```sh
cd /home/willow/reverse-toolkit/app
env RUSTUP_TOOLCHAIN=stable \
  RUSTC=/home/willow/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc \
  RUSTDOC=/home/willow/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustdoc \
  /home/willow/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo build
```

## Live dev loop (important, user preference)

- Keep the app open. The user watches it tiled on the left half; OpenCode stays on the right.
- Target geometry: `952x1042` at `8,68` on the left monitor. After every new build, swap the
  window in place and preserve/tile that geometry. Do not leave the user with a closed or blank
  window.
- Use `scripts/dev-reload.sh` for the build and swap. It keeps the old window visible until the
  new one has painted.
- Reload after every finished batch, not at the end of the session.
- The user runs the debug build. Release is available but was intentionally cancelled; do not
  switch to release unless asked.

## UI contract

- Sidebar order: Clippy (image), Terminal (`>_` left, large), CATALOG heading, search bar,
  catalog titles. System items at the bottom.
- Search: magnifier on the left plus the word `Search`; no long hint. Typing filters both
  built-ins and catalog rows.
- No outlines/glow on Clippy or Terminal buttons.
- Sidebar splitter resizes 190 to 380 px; repaint capped at 60 Hz and 2 px.
- Catalog first: built-in engines are listed inside the catalog, grouped by function, followed
  by the catalog categories. No separate flat ENGINES list.
- App is a native GPUI app; no web view.

## Current state

- Checkpoint commits: `ecfc8b4` (GuardDuty/CloudTrail), `1d7271f` (catalog wave 2),
  `0ec4d92` (RDS posture), `3afd9ad` (registry DACL), `a61230e` (Java loops), `1a9fdbb`
  (APK signing), `4916f8a` (CSR), `17a38d4` (symbolized stack). `git log -1` is authoritative.
- Test suite: 281 passed, 28 ignored, full suite green. Includes real ext4, synthetic exFAT,
  NTFS testfs1, DEX Smali/Java bodies, a synthetic registry hive, SigV4, PBKDF2/scrypt, symbolic
  solver and executor vectors.
- 33 engine families, 148 catalog tools in 15 categories.

### Native engines already present

- Static binary analysis: ELF, PE, Mach-O, archives, strings, functions, call graph, x86/x64
  disassembly, micro-emulator, packer/checksec/capa, carve/entropy, YARA, secrets, indicators, pcap
  (DNS/HTTP/TLS SNI), archive/APK/OLE triage, UEFI.
- `.NET`: CLI metadata, types, methods, fields, IL with resolved tokens (`app/src/dotnet.rs`).
- EVTX: events, timeline, high-signal detections (`app/src/evtx.rs`).
- Supply chain: SBOM/CycloneDX from 13 manifest families plus offline advisories; IaC scanner for
  Dockerfile, Compose, Kubernetes, Terraform, GitHub Actions (`app/src/supply.rs`).
- Host audit: accounts, SSH policy and authorized-key permissions, NOPASSWD sudoers, global
  LD_PRELOAD, writable-path systemd units, listeners, processes, cron, SUID, kernel hardening
  and Docker (`app/src/hostaudit.rs`).
- SDR: cu8/cs8/cs16/cf32/WAV IQ, FFT, carriers, occupied bandwidth, spectrum, waterfall,
  modulation hints (`app/src/sdr.rs`).
- RFID: EM4100, Wiegand 26/34, Mifare UID (`app/src/rfid.rs`).
- Recon: DoH records, HTTP banner, crt.sh subdomains, username enumeration
  (`app/src/recon.rs`).
- Android DEX: header/classes plus method code decoded to Smali with the native Rust `dex` and
  `dalvik` crates (`app/src/dex.rs`, `app/src/smali.rs`). A linear Java expression body lifts
  common opcodes (constants, moves, fields, calls, arithmetic, branches, arrays, returns),
  simple forward-if, if/else, while and do-while blocks, and a method-level xref table for
  `.dex` and APK entries. For loops and compound conditionals still use labels.
- APK: `classes.dex` is extracted and shown as Smali/Java in the Archive tab. The v2/v3/v3.1
  APK Signing Block reader lists signer certificates and SDK ranges, checks the 1 MiB chunked
  content digest and verifies RSA PKCS#1/PSS, ECDSA P-256 SHA-256/SHA-512 and DSA SHA-256
  signatures (`app/src/apksign.rs`). Validated against a real v3.1 + v2 signed APK.
- Disk images: MBR and GPT partition tables, FAT12/16/32 listing with long names and deleted
  entries, ext2/3/4 directory traversal with inode numbers and mtime, and a file timeline
  (`app/src/disk.rs`). Deleted ext directory entries and unlinked inodes are listed with
  size/mtime and free-inode noise filtered. exFAT directory sets (including deleted entries) and NTFS MFT records
  (`$FILE_NAME` paths, sizes, timestamps, deleted records) are also listed. NTFS MFT is read
  with a `$MFT` runlist pass, so fragmented MFT layouts are followed. `image | /inner/path`
  extracts a file from FAT, ext, exFAT or NTFS with a hex and text preview; `inode:N` recovers
  an ext unlinked inode, `rec:N` reads an NTFS MFT record (including deleted records),
  `ads` enumerates every named NTFS alternate data stream and `path:stream` extracts one.
- Memory images: raw, crash-dump and ELF-core scanner for PE/ELF modules with PE export and ELF
  symbol resolution, nearby paths, process names, complete embedded regf registry hives with
  autoruns, and high-signal strings (`app/src/mem.rs`). A full process/token walk still needs
  Volatility-style kernel symbol tables.
- Registry hives: native regf parser for nk/vk cells, lf/lh/li/ri lists, resident and big-data
  values, timestamps, typed value rendering, Run/RunOnce/Winlogon/Services/IFEO persistence
  paths, owner/group/DACL security descriptors, and unlinked/deleted key cells from an aligned
  cell carve (`app/src/registry.rs`), shown as an analysis tab for .hive/.dat files.
- Live process/debugger: /proc list, maps, threads, fds, sockets and environment names, x86_64
  ptrace attach with registers/bytes/stack, an RBP-chain call stack with module offsets and ELF symbols,
  per-thread backtraces, DWARF file:line resolution when debug info is present, one-shot
  software breakpoints with byte restoration, and single-step with per-instruction disassembly
  (`app/src/proc.rs`).
- Fuzzing: black-box mutation runner with crash/timeout detection, output-fingerprint corpus
  growth, crash deduplication, delta-minimized reproducers and saved triggering inputs
  (`app/src/fuzz.rs`).
- Plists and iOS backups: XML/binary plists, key rendering, Manifest.db inventory,
  Manifest.plist/Status.plist encryption, passcode and keybag metadata, and expanded MVT-style
  indicators (`app/src/plistscan.rs`).
- Web security checks: headers, cookie/token hygiene, HSTS, CORS, methods, sensitive paths with
  soft-404 avoidance, and GET-only Nuclei-style YAML templates with status/word/regex/size,
  DSL and binary matchers (`app/src/webcheck.rs`).
- Sigma: YAML rule loader, field modifiers (including CIDR), boolean conditions, logsource
  service/category filters, count/sum/avg/min/max aggregations and near correlation over
  timeframes (`app/src/sigma.rs`).
- Crypto primitives: AES-256-GCM, ChaCha20-Poly1305, HMAC-SHA256, PBKDF2 (SHA-1/256/512),
  scrypt, Argon2id, RSA key generation and PKCS#1 v1.5 sign/verify, PKCS#10 CSR generation
  (hand-built DER, OpenSSL-verified), X25519, Ed25519 and secure random
  (`app/src/cryptoprim.rs`).
- Symbolic solver: u8/u16/u32/u64 bit-vector constraints with add/sub/mul/bitwise/shift,
  comparisons and boolean conditions over the pure-Rust varisat SAT backend
  (`app/src/symbolic.rs`). The bounded x86/x64 executor in `app/src/symexec.rs` lifts mov, lea,
  arithmetic, logic, shifts, cmp/test, push/pop, direct call/ret and jcc into that core, forks on
  data-dependent branches, and solves for stack argument bytes. It stops at syscalls, symbolic
  addresses, calls outside the code blob, vectors and unsupported opcodes, with step, path and
  time budgets.
- Pcap depth: TCP payloads and stream previews, HTTP detail, ICMP/DHCP/ARP, a Suricata-style
  alert set, TLS certificate extraction from handshake streams, and a timed flow log with
  duration, per-direction bytes and TCP flags (`app/src/pcap.rs`).
- Nmap-style service detection: SSH/HTTP/SMTP/FTP/MySQL/Redis/VNC/Memcached version parser,
  active EHLO/PING/version probes, passive banner OS hints and a best-effort raw ICMP TTL probe
  (`app/src/portscan.rs`).
- Payload encoders: XOR, base64, C/Python/PowerShell delivery formats and two-stage assembly
  with raw/length-prefixed/XOR layouts (`app/src/exploit.rs`).
- Cloud posture: offline AWS/GCP/Azure/Kubernetes/Docker credential and config audit plus a
  project key-material scan with redaction. Live AWS STS GetCallerIdentity and S3 ListBuckets
  use native SigV4, with S3 public-access-block and default-encryption posture, IAM password
  policy, IAM users/MFA posture, active access-key age, EC2 security groups open to the
  internet, RDS public/unencrypted instances, GuardDuty coverage and CloudTrail logging. Azure client-credentials token exchange,
  subscription listing, NSG internet exposure, Key Vault posture, VM, disk, SQL and public IP
  inventory, and storage account settings are live. GCP
  authorized_user ADC uses the refresh-token flow for live project listing, and service_account
  ADC uses a native RS256 JWT (`app/src/cloud.rs`). API tokens and keys are never printed.
- Existing utilities: CyberChef pipeline, hash cracker, RSA attacks, exploit kit, port scan, web
  discovery, fingerprint, TLS, JWT, hash ID, base/checksum/UUID/PEM/CIDR/epoch, flights, OSINT
  cameras, threat intel, Arch/Kali terminal.

## Next queue (original list)

Do these one at a time. Each one is a batch: implement, test, reload preserving geometry, commit,
push, update this file.

1. DONE: APK `classes.dex` extraction and Smali in the Archive tab.
2. DONE: MBR/GPT, FAT12/16/32, ext2/3/4, ext deleted inodes, exFAT and NTFS MFT listing,
   resident/non-resident extraction, ext `inode:N` recovery and NTFS named streams.
3. DONE: symbol-free memory module/string scan. Next add a symbol-aware process/registry walk.
4. DONE: /proc inspector, ptrace register/stack capture, one-shot breakpoints and single-step.
5. DONE: black-box fuzzing with crash/timeout capture, output novelty feedback and delta
   minimization. Edge coverage still needs an instrumented target.
6. DONE: plist rendering, Manifest.db inventory, backup encryption/passcode/keybag metadata
   and expanded MVT indicators.
7. DONE: low-impact web checks, TLS/token hygiene and Nuclei-style YAML template loading.
8. DONE: Sigma rule parser, EVTX matcher, logsource filters and aggregation/timeframe windows.
9. DONE: AES-GCM, ChaCha20-Poly1305, HMAC, PBKDF2, scrypt, Argon2id, RSA sign/verify,
   PKCS#10 CSR generation, X25519 and Ed25519.
10. DONE: SAT-backed bit-vector solver and a bounded x86/x64 symbolic executor with a Symbolic
    analysis tab. Taint tracking remains a follow-up.
11. DONE: TCP payload/stream summaries, HTTP detail, ICMP/ARP/DHCP, payload alerts, TLS
    certificate extraction and timed flow logs.
12. DONE: service version detection, active probes, passive OS hints and a best-effort TTL probe.
13. DONE: XOR/base64 encoders, C/Python/PowerShell delivery formats and staged payload assembly.
14. DONE: offline cloud audit; live AWS identity, S3 public-access block and encryption, IAM
    password policy, EC2 exposure; live Azure subscriptions, NSG exposure and storage posture.

## Next hardening queue

The original list is complete. Continue with these, one per batch:

1. Java control flow: for loops and compound conditionals from the DEX CFG. Forward ifs,
   if/else, while and do-while blocks are structured; the rest still uses labels.
2. DONE: APK v2/v3/v3.1 parsing and RSA, ECDSA P-256 and DSA verification.
3. Process: PDB/PE symbol resolution for Windows dumps. ELF symbols, DWARF file:line and
   per-thread backtraces are done.
4. Registry: transaction log replay (LOG1/LOG2) and big-data value vectors. Security
   descriptors are done.
5. Cloud: AWS RDS/GuardDuty/CloudTrail and Azure SQL/disk/Key Vault/VM/public-IP posture are
   in. Remaining: broader AWS network/IAM inventory.
6. Sigma: near correlation is in; ordered sequence correlation remains.
7. Disk: deeper NTFS deleted-file carving and index-slack recovery. Record extraction, ADS
   enumeration and deleted exFAT entries are done.
8. Memory: Volatility-style kernel profiles for a full process/token walk.

## First pass complete

The original 14-item queue has a working native pass for every item. Several are deliberately
bounded: ext has no deleted-file carving yet, NTFS/exFAT are detect-only, the symbolic solver has
no binary lifter yet, cloud is offline-only, and the DEX UI is a Smali text pass. Extend these
while doing the BlackArch/Kali wave.

## BlackArch and Kali wave

- Generated `app/catalog-blackarch.txt` (2,863 tools) and `app/catalog-kali.txt` (358 packages)
  from the live indexes. The parser is `catalog::parse_extended`.
- Sidebar `EXTENDED` entries open a paged view (80 rows per page) with search, top-category
  chips, mapped-only and reference-only toggles, and family-level engine mapping. The Engine
  coverage view reports mapped/total and per-family counts for both catalogs. Base catalog tests
  remain at 148 tools.
- Mapping is category/name heuristics (`catalog::engine_for_ext`), not a byte-for-byte port of
  every upstream tool. The UI says "mapped: <family>", the engine's capability line, and
  "reference" rather than claiming full parity.
- Current coverage: BlackArch 2705 of 2863 rows mapped, Kali 275 of 358 packages. Rows are
  grouped into functional categories (Binary analysis, Web, Network and recon, Wireless and RF,
  Crypto and credentials, Defensive and forensics, Cloud and identity, Exploitation, Mobile and
  archives, Code audit, Encoding and utilities, Utilities and automation) in the extended
  catalog and coverage view. Packaging prefixes (`python-`, `python2-`, `perl-`, `ruby-`) are
  normalized before family lookup.
- Next in this wave: keep replacing reference rows as engine families expand.
- DEX hardening: the Java view now lifts common opcodes to linear statements and labels, but it
  does not yet structure branches/loops into Java blocks or lift every opcode. Smali remains the
  authoritative listing.
- Never commit the raw downloaded HTML; the two generated catalog files are the source of truth.

## House rules

- No AI indication: no `Co-Authored-By`, no "Generated with", no em/en dashes in code or commits.
- No secrets: `git grep -nE 'gsk_|cfut_|457cae27'` must be clean.
- Commit logical chunks and push `main`. Pushing runs with the sandbox disabled.
- Tests before commit. The slow `analyzes_own_binary` test may be skipped with
  `--skip analyzes_own_binary`.
- Generated demo screenshots/videos live under `/tmp/opencode/reverse-toolkit-demo`; never commit
  them.

## Known issues

- Debug builds are much slower than release; the splitter is throttled but still debug-speed.
- KWin clamps the window minimum to 1000 px when moved; `xdotool key super+Left` restores the
  952x1042 left tile.
- `spectacle -a` can capture the previously active browser if focus changes; verify the active
  window before sharing a capture.
- The nested `reverse-toolkit/` directory in the repo root is an old untracked clone; leave it
  alone and do not commit it.

# Tool audit - mismatches and completeness

Every catalog row (148 tools, 15 categories) maps to one native engine. The engines
are real and run offline, with the exception of GitReverse (GitHub API), the update
check, the Clippy model download, and - new this pass - live Recon. This file goes
category by category: what the engine actually does, where it does NOT match the named
tool, and what is not yet complete.

Status legend: FULL = faithful native coverage; PARTIAL = covers the core but not the
tool's full scope; PROXY = a reasonable native stand-in, not the same capability.

## 1. Reverse engineering -> Functions / Decompile / Disassembly / Overview / Emulate
- Function discovery, multi-arch disassembly (iced-x86), call graph, symbol demangling
  (Itanium C++ / Rust), micro-emulator, hex/overview. **FULL** for static triage.
- Mismatch: "Decompiler (pseudo-C)" is a heuristic pseudo-C, not a true decompiler like
  Ghidra or RetDec. **PARTIAL** - fine for reading small functions, not whole-program C.
- Binary Ninja API and GDA keep their caveat (proprietary; cannot be ported natively).

## 2. Pentest frameworks -> Exploit
- Exploit-dev primitives: cyclic pattern + find, bad-char table, NOP sled, p32/p64,
  shellcode snippets, C export. **PROXY** for PwnTools/PEDA/GEF/pwndbg helpers.
- Mismatch: Metasploit is a framework with a live module/exploit DB and sessions; none
  of that is present. Mapped here only for the exploit-building overlap. **PROXY**.

## 3. Malware analysis -> Detect
- Packer/compiler/capability detection, YARA scanning, IOC + ATT&CK extraction,
  checksec. **FULL** for offline sample triage.

## 4. Network analysis -> Packets   [EXTENDED THIS PASS]
- Offline pcap AND pcapng parsing (pcapng was claimed earlier but missing; now real:
  SHB byte order, per-interface link types, EPB/SPB). Application layer decoded: DNS
  queries and answers (A/AAAA/CNAME, NXDOMAIN, DNS over TCP), HTTP requests with Host
  and User-Agent, HTTP responses, TLS ClientHello SNI. Rolled up into a deduplicated
  "hosts and requests" list with Send to Clippy. Verified on real curl / 1.1.1.1
  traffic. **FULL** for Zeek-style offline triage of saved captures.
- Mismatch: Wireshark/tcpdump also do LIVE capture; this engine parses a saved capture
  file only. Live capture needs raw sockets / elevated privileges - not implemented.

## 5. OSINT and recon -> Recon (live)   [COMPLETED THIS PASS]
- NEW engine `recon.rs`: real network lookups - DNS-over-HTTPS (A/AAAA/MX/NS/TXT, or
  reverse PTR) via Cloudflare 1.1.1.1, plus an HTTP(S) banner probe. Keyless, target is
  user-entered. Covers the DNS/host/subdomain work of theHarvester, Amass, Subfinder,
  Recon-ng. **FULL** for DNS + banner recon.
- Still PROXY for username-search tools (Sherlock, Maigret) and for anything needing a
  paid API (Shodan/Censys) - those require per-site keys and are out of scope here.

## 6. Forensics and IR -> Indicators
- Offline IOC/indicator extraction from a file. **PARTIAL** for the triage portion of
  Volatility/Autopsy-class tools; no memory-image or disk-image forensics.

## 7. Crypto and passwords -> Crack / Crypto
- Hash cracker (dictionary + short incremental brute; MD5, SHA-1, SHA-256, SHA-512, NTLM), RSA attacks
  (trial, Fermat, Wiener) up to ~2^126. **PARTIAL / PROXY**.
- Mismatch: Hashcat/John are GPU-scale with hundreds of modes; this is a small CPU
  cracker for CTF/teaching (documented shortcut). SageMath is general CAS - not ported.
- CyberChef [EXTENDED THIS PASS]: added From Decimal / Chr(), From Binary, HTML entity
  decode, Unescape (\x \u \u{} %u), Decode UTF-16LE (PowerShell -EncodedCommand), URL
  encode, SHA-512, URL-safe Base64, and **Magic**: searches decode chains up to depth 3
  and ranks recipes whose output reads as text, with one-click "Use".

## 8. Hardware, firmware, IoT -> Carve
- Signature carving + entropy map (Binwalk-style) and a UEFI firmware scanner. **FULL**
  for extraction/triage; firmware emulation (FirmAE/Firmadyne) is not present. **PARTIAL**.

## 9. Mobile -> Archive   [EXTENDED THIS PASS]
- Archives are now unpacked, not just listed: stored/deflate extraction with a 64 MiB
  zip-bomb cap. APK: the binary AndroidManifest (AXML) is decoded back to XML and
  summarised MobSF-style (package, versions, SDK levels, permissions with dangerous ones
  flagged, components with exported status, intent actions, debuggable / allowBackup /
  cleartext flags). Each classes*.dex inside the APK is parsed. JAR: MANIFEST.MF and
  class count. OOXML (.docm/.xlsm): vbaProject.bin is pulled out and analysed.
- Office / olevba: VBA **source is now recovered** (FAT + mini-stream reading, MS-OVBA
  decompression checked against the spec's own test vector, dir-stream module table),
  with olevba-style AutoExec / Suspicious / IOC flags and Send to Clippy for
  deobfuscation. **FULL** for olevba's static extraction.
- Mismatch: JADX produces full Java source; this lists DEX classes/strings, not a Java
  decompile. MobSF's dynamic analysis is not present. No real APK was available to test
  against locally; AXML decoding is covered by unit tests on a built manifest.

## 10. Fuzzing and vuln research -> Exploit
- **PROXY / GAP**: fuzzers (AFL++, LibAFL, Honggfuzz, Syzkaller) do coverage-guided
  input generation against a target harness. The app has no fuzzing loop; these rows map
  to the exploit-dev primitives only. This is the weakest match in the catalog.

## 11. Blue team and threat intel -> ThreatIntel (live) + Indicators   [COMPLETED THIS PASS]
- NEW engine `threatintel.rs`: MISP and OpenCTI now map to live, keyless feeds - a CVE
  id is checked against the CISA Known Exploited Vulnerabilities catalog; an IPv4 is
  checked against the abuse.ch Feodo Tracker botnet-C2 blocklist. **FULL** for those two
  feeds (verified live against Log4Shell CVE-2021-44228 and a clean IP).
- Wazuh/Osquery/Falco/CrowdSec/ClamAV/Chainsaw/Hayabusa stay on Indicators (host agents
  and log tools - not feed lookups). Adding more feeds (OTX, ThreatFox) is incremental.

## 12. Cloud and containers -> Secrets
- File-based secret scanning (Gitleaks-style). **PARTIAL**.
- Mismatch: Prowler/ScoutSuite/Kubescape audit a LIVE cloud account or cluster through
  its API; this scans files/IaC for secrets only. No cloud API posture checks.

## 13-15. Practice environments / Tool collections / Research orgs
- Plain links, no engine. **Correct by design** - these are references, not tools.

## Networking status (the "make the app access the network" ask)
Already networked: GitReverse (GitHub API), update check, Clippy model download,
**Recon** (DNS/HTTP), and **Threat intel** (CISA KEV + abuse.ch Feodo). The remaining
network-shaped gaps, in priority order, are:
1. More threat-intel feeds (AlienVault OTX, abuse.ch ThreatFox/URLhaus) - incremental.
2. Live cloud posture checks for category 12 (needs user cloud credentials - sensitive).
3. Live packet capture for category 4 (needs elevated privileges).
Items 2 and 3 carry credential/privilege requirements, so they are deliberately not
auto-enabled.

## Bottom line
The offline analysis engines (categories 1,3,8 and the file-parsing parts of 9) are
faithful. The honest PROXY/GAP rows that remain are: true decompilation (1), Metasploit
framework (2), live capture (4), GPU cracking (7), full Java decompile (9), real fuzzing
(10), and live cloud posture (12). "Fully complete" for all 148 third-party tools is not
achievable natively - each proxy row above would be its own sizeable engine. This pass
closed the OSINT/recon gap (live DNS/HTTP) and the threat-intel gap (live CISA KEV +
abuse.ch Feodo). The following pass made archives actually unpack (APK manifest, DEX in
APK, JAR, OOXML macros), recovered VBA source (olevba), added pcapng + DNS/HTTP/TLS-SNI,
CyberChef Magic and deobfuscation ops, SHA-512 cracking, and fixed format detection for
every non-executable file (it always said "Unknown").

## BlackArch port (ongoing)
Tracker: `blackarch.tsv`, every tool from https://www.blackarch.org/tools.html (2,877) with
a status: `native: <engine>`, `todo`, or `excluded`. Tools are ported one at a time (or one
engine per family of near-identical tools), each with tests and a commit.
- Note: BlackArch's list omits tools already in Arch's official repos (nmap, binwalk,
  hashcat, john, radare2, wireshark...), so those are covered by our engines but are not
  rows in the tracker.
- Excluded (162): the dos, backdoor, keylogger, spoof and social (phishing kit) categories.
  Rebuilding denial-of-service, backdoor, keylogger or phishing tooling is not done here.
  A few OSINT tools tagged only `social` get reviewed individually when reached.
- "native" means the tool's core job runs natively (for example unicornscan's TCP
  scanning, not its UDP mode); the per-engine sections above list what each engine does.
- Port #1: `portscan.rs`, a TCP connect scanner with banner grabbing (nmap -sT style,
  naabu, unicornscan, sandmap, scanless). Verified on this machine: a full 1-65535 scan of
  localhost in 1.8 s found exactly the ports `ss` reports as listening.
- Port #2: `webdisco.rs`, web content discovery (dirb, dirble, dirbuster-ng, dirsearch,
  feroxbuster, ffuf's directory mode, filebuster, lulzbuster, rustbuster). Built-in list of
  common paths plus any wordlist file, 32 workers, redirects reported not followed, 401/403
  counted as found, soft-404 filtering from a random-path baseline. Verified against a real
  Python http.server: every planted file and directory found, no false positives. Not
  ported: recursion into found directories and ffuf's general-purpose FUZZ keyword.
- Port #3: `fingerprint.rs`, web technology and WAF identification (whatweb, webtech,
  webanalyze, wig, blindelephant, cms-explorer, cmseek, httprint, wafw00f, identywaf,
  whatwaf, wafp): ~75 signatures over headers, cookies, meta generator and page markers,
  versions where exposed, one wafw00f-style blocking probe, missing security headers.
  Checked passively on wordpress.org, python.org, github.com, cloudflare.com and
  nextjs.org (two weak signatures found and fixed); the active probe is tested only on a
  local server. WAF bypass tools (wafninja, wafpass) are not ported. Signature count is far
  below Wappalyzer's thousands; this is the common-stack core.
- Port #4: `tlsinspect.rs`, TLS and certificate scanning (sslscan family): TLS 1.3/1.2 by
  real rustls handshakes, TLS 1.0/1.1 by a hand-built ClientHello, negotiated suites,
  trust against the Mozilla roots, a bounds-checked DER parser for subject, issuer, SANs,
  validity, key size and signature, and findings. Checked against badssl.com (expired,
  self-signed, wrong host, TLS 1.0 only), github.com and rust-lang.org, plus a local
  rustls server in the tests. Not ported: full per-cipher enumeration, and
  vulnerability probes such as Heartbleed and ROBOT.

## Built-in terminal: real Arch Linux and Kali Linux

Not an imitation any more. `vlinux.rs` installs the official root filesystems (Arch's
bootstrap tarball from geo.mirror.pkgbuild.com, Kali's NetHunter rootfs from
kali.download), unpacked natively in Rust (tar + zstd / xz), and runs them:

- Linux host: a rootless container the app makes itself (`reverse-toolkit --rt-linux`):
  new user, mount, PID and UTS namespaces, fresh /proc, the host's /dev and /sys, chroot.
  You are root inside; the host is untouched outside `<config>/vlinux/<distro>/`. First
  boot runs the real `pacman-key` / `pacman -Syu` (Arch) or `apt-get update` (Kali) and
  installs fastfetch (both), vim / nano (Arch) and nmap, whatweb, sslscan, gobuster, dirb,
  wfuzz, sqlmap (Kali). Everything else is the distro's own package manager.
  Limit: only your own user id is mapped (no /etc/subuid range), so programs that switch
  to another user fail; pacman's DownloadUser and apt's sandbox user are turned off.
- Windows host: WSL's own `archlinux` and `kali-linux` distributions (`wsl --install -d`).
- macOS: not possible without a VM (no Linux kernel); the view says so.

`terminal.rs` is a real terminal: a PTY (ConPTY on Windows) with an xterm screen
(`vt100`), so vim, htop, less, colours and the cursor work. Every key goes to the shell
(Esc included; Ctrl+Shift+V / C paste and copy the screen); the wheel scrolls 5000 lines
back. The toolbar shows disk use against a budget you set (-/+, remembered) and Erase
(click twice) deletes a system. `reverse-toolkit --rt-linux-install arch|kali` sets one up
without the window.

## Clippy: Claude connector, context, environment, knowledge, models, sounds

- Claude connector (`claude.rs`): Clippy can answer through the Anthropic Messages API
  (Claude Opus 5.5, streamed over server-sent events) instead of the local model. Key from
  ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN, or `/key <key>` in the chat (saved owner-only
  in the config directory; `/forget-key` removes it). GitReverse uses the same credentials.
- Context bar: tokens in use against the window (1M for Claude, 128K for Llama 3.x), from
  the API's or tokenizer's own count after each reply, estimated before.
- Environment: chips choose what Clippy is shown: host OS, the open file and its analysis,
  the terminal session, and app knowledge.
- App knowledge (`knowledge.rs`): README, this audit, the catalogue and the BlackArch tracker
  (now with descriptions) are indexed for BM25 search; the best passages for each question
  go into the prompt. Refreshed from the repository's main branch on every update check
  (and by a Refresh button), so it stays current between releases. This is retrieval, not
  weight training: the model reads the material at answer time. A 1B model still misreads
  it sometimes; the 3B / 8B models or Claude use it far more reliably.
- Local models: Llama 3.2 1B (0.8 GB), Llama 3.2 3B (2.0 GB), Llama 3.1 8B (4.9 GB), one
  shared tokenizer; download or switch from Clippy.
- Sounds: Clippy's original effects (clippy.js), cued to the frames of the thinking /
  processing / writing animation and played while a reply generates (rodio). Idle is
  silent, as in the original. Sound on/off is remembered.
- Windows: Space now types in every input (GPUI on Windows reports it as a named key with no
  character).

## Clippy: model picker, local speed, CPU meter, PipeWire

Click the model name in the chat box: Llama 1B / 3B / 8B (select, or download), your own
.gguf, or Claude Opus 5.5 / Sonnet 5.5 / Haiku 5.5 / Fable 5.2 with an effort level (low to
max) and the API key state. The local model now loads once and stays in memory (it was
reloaded from disk on every message, which made the 8B look stuck), and the reply shows
what it is doing (loading, reading N tokens, writing) and a CPU meter. On Linux, Clippy's
sounds play through PipeWire natively (cpal's PipeWire host, ALSA when PipeWire is not
running); the Linux build moved to Ubuntu 24.04 for libpipewire 0.3.53+.


## New native tools and Claude account sign-in

Three small pure-Rust tools in the Engines sidebar: a JWT inspector (decode header and
payload, render time claims as dates, verify HS256/384/512), a hash identifier (name the
likely algorithm from length, charset and prefix, flag what the built-in cracker handles),
and a base converter (one integer as hex/dec/oct/bin, LE/BE bytes, ASCII, signed).

Clippy can now sign in with a Claude account instead of pasting an API key. "Sign in with
Claude account" opens Anthropic's own approval page in the browser (OAuth with PKCE, no
client secret); the user pastes the code back with /login <code>, and the tokens are stored
owner-only and refreshed automatically. Account tokens are sent as a bearer token with the
oauth beta header and the Claude Code system preamble the account requires; an API key (/key
or ANTHROPIC_API_KEY) still works and env vars take priority. Sign out with /logout.

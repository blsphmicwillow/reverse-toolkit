# Reverse Toolkit

A native, cross-platform reverse-engineering workstation written in **Rust** with
**[GPUI](https://www.gpui.rs/)** (Zed's GPU-accelerated UI). It carries a curated catalog of
148 reverse-engineering / security tools and covers every tool row with a native engine
**in the app**: no Python, no Java, no external binaries to install. Click a catalog entry and
the matching native engine opens; the `Engine coverage` view lists the full mapping.

The app source is in [`app/`](app/).

## Install

Prebuilt packages are attached to every GitHub release:

- Linux: AppImage, `.deb`, `.rpm`, and `.tar.gz`
- Windows: portable `.exe` and a per-user NSIS setup
- macOS: `.dmg` and `.zip` for Apple Silicon and Intel
- FreeBSD: `.pkg` and `.tar.gz`
- OpenBSD / NetBSD: source tarball built by `install/install.sh`
- Arch Linux: `packaging/PKGBUILD`

Use `install/install.sh` on Linux, macOS and the BSDs, `install/install.ps1`
for the Windows setup, or `install/install-portable.ps1` for the portable exe. Packaging details are in [`packaging/`](packaging/).

## What it does

### Native analysis engines (`Analyze file`, or drop a file on the window)
One static pass over any file produces, across tabs:

- **Overview** - MD5 / SHA-1 / SHA-256, size, entropy, format, architecture, entry point,
  full section table with per-section entropy, imports, exports, libraries, and a hex view.
  Parses ELF, PE/PE32+, Mach-O (incl. fat), archives; recognises ZIP/APK/JAR, DEX, Java class, WASM.
  *(covers the everyday job of PEfile / LIEF / ImHex)*
- **Functions** - symbol and prologue based function discovery (ELF / PE / Mach-O), a function
  list with per-function disassembly, caller search and approximate pseudo-C output.
  *(Ghidra / radare2 / Cutter / Rizin / x64dbg / RetDec / Binary Ninja / Capstone)*
- **Disassembly** - x86 / x86-64 disassembly at the entry point. *(Capstone)*
- **Emulate** - a small x86 / x64 micro-emulator that steps the entry point on a synthetic stack
  and shows the register trace and memory writes. No syscalls, no execution of the file.
  *(Unicorn / angr / Qiling / Speakeasy / Triton)*
- **Strings** - ASCII and UTF-16LE string extraction. *(FLOSS static strings)*
- **Detect** -
  - packer / compiler / runtime signatures: UPX, ASPack, Themida, VMProtect, PyInstaller, Go,
    Rust, .NET, Electron, GCC/Clang/MSVC, ... *(Detect It Easy)*
  - binary hardening: RELRO, stack canary, NX, PIE, FORTIFY, ASLR/DEP/CFG/SafeSEH, Authenticode,
    Mach-O PIE/encryption *(pwntools checksec)*
  - capability tags: process injection, networking, anti-debugging, persistence, crypto, ... *(capa)*
  - PE **imphash** *(pefile)* and a hash-type identifier *(hashid / hashcat-john companion)*
- **Carve** - binwalk-style embedded-file signature scan (40+ magics) plus an ASCII entropy map
  to spot packed / encrypted regions. *(Binwalk)*
  For UEFI firmware: volume headers, FFS files with GUID and type, and section types.
  *(UEFITool / CHIPSEC, read side)*
- **YARA** - a built-in rule set (injection combos, shellcode prologues, encoded PowerShell,
  C2 indicators, ransomware wording, credential access, anti-analysis, webshells, private keys)
  with match offsets. *(YARA / YARA-X, rule-shape subset)*
- **Secrets** - hardcoded API keys / tokens / private keys (AWS, GitHub, Slack, Stripe, Google,
  OpenAI, JWT, SSH/PGP/RSA private keys, ...), redacted, with offsets. *(Gitleaks / TruffleHog)*
- **Packets** - for `.pcap` captures: decode Ethernet / IPv4 / IPv6 / TCP / UDP, per-packet
  summaries with TCP flags, and a conversation table. *(Wireshark / tshark / Zeek, read side)*
- **Indicators** - URLs, domains, e-mail addresses, IP addresses, CVE IDs and handles found in
  the file, MITRE ATT&CK technique tags from the symbols and strings, and a page-aligned PE / ELF
  module scan for raw memory images. *(SpiderFoot / theHarvester / MISP / Sigma / Chainsaw /
  Volatility / MemProcFS, offline read side)*
- **Archive** - for ZIP / APK / JAR / IPA / OOXML: central-directory listing and mobile/Java
  triage (AndroidManifest, DEX count, native-lib ABIs, manifest). *(Apktool / JADX / MobSF triage)*
  For a `.dex` file: header, string/type/prototype/field/method counts and the class list with
  per-class method and field counts, access flags and superclass. *(Androguard / JADX / GDA,
  header and class pass)*
  For an OLE document (`.doc`, `.xls`, `.ppt`, `.msi`): stream list, document type, and a VBA
  macro project flag with the module names. *(Oletools / olevba, stream pass)*

### CyberChef (native)
A live operation pipeline: Base64 / Base32 / Hex encode-decode, URL decode, ROT13, XOR,
Gunzip / Zlib / raw inflate, reverse, MD5 / SHA-1 / SHA-256. Build a recipe by clicking ops;
output updates as you type or paste. Includes a single-byte **XOR brute-force** ranking.

### Hash cracker (native)
Dictionary (built-in list + any file you load as a wordlist) and incremental brute force for
MD5, SHA-1, SHA-256 and NTLM, with hash-type identification. *(Hashcat / John the Ripper)*
For authorized testing only.

### Exploit kit (native)
A De Bruijn cyclic pattern and offset finder, bad character table, NOP sled, `p64` / `p32`
little-endian packing, built-in null-free x86 and x64 shellcodes with C arrays and an opcode
annotation, and AFL-style corpus mutations of the argument. *(Metasploit / pwntools / PEDA /
Pwndbg / GEF / Keystone, static side)* For authorized testing only.

### GitReverse (built in)
Click any catalog entry (or paste `owner/repo` and press Enter) to turn a GitHub repository into a
**reverse-engineered build prompt** - the behaviour of the `gitreverse.com` service, in-app.
It fetches the repo's metadata, README and file tree and, with `ANTHROPIC_API_KEY` set, writes the
prompt with Claude; otherwise it emits a structured offline template. Catalog links use the
`gitreverse.com` host so they open straight to the reversed prompt in a browser too.

## Build & run

Requires a recent Rust toolchain.

```sh
cd app
cargo run --release
```

Open a file from the toolbar, drop one on the window, or pass it on the command line:

```sh
cargo run --release -- /path/to/binary
```

The monospace font is embedded in the binary, so the executable is self-contained.

### Linux build dependencies
`libxkbcommon`, `wayland`, `libxcb`, `vulkan-loader`, `fontconfig`, `freetype`, `alsa-lib`
(see the `apt` line in [`.github/workflows/release.yml`](.github/workflows/release.yml) for exact Debian package names).

## Downloads / releases

Pushing a `v*` tag builds and attaches, via GitHub Actions:

- **Windows** - `reverse-toolkit-windows-x86_64.exe`
- **macOS** - `reverse-toolkit-macos-arm64.zip` and `reverse-toolkit-macos-x86_64.zip` (`.app` bundles)
- **Linux** - `reverse-toolkit-linux-x86_64.AppImage` and a `.tar.gz`
- **FreeBSD** - `reverse-toolkit-freebsd-x86_64.tar.gz`

Each push to `main` builds the same four sets as workflow artifacts, so every commit has a
downloadable build. Each build embeds its git commit, and the app compares it with `main`
(see Updates).

If one platform job fails, the release still publishes the assets that built. The failed job
stays visible in Actions, with its log.

## Install

The release assets are the ones the workflow builds. The installers in [`install/`](install/)
download the same files from GitHub and install them for the current user.

Linux, macOS and FreeBSD:

```sh
sh install/install.sh                 # latest release, ~/.local/bin (Linux, FreeBSD)
sh install/install.sh --version v1.0.2 --prefix ~/.local
```

Windows:

```powershell
powershell -ExecutionPolicy Bypass -File install\install.ps1
powershell -ExecutionPolicy Bypass -File install\install.ps1 -Version v1.0.2 -InstallDir C:\Tools\ReverseToolkit
```

The Linux script also writes a desktop entry. The Windows script adds a Start menu shortcut
(`-NoShortcut` turns it off). Both fail with a clear message when the CPU type has no build.

## Updates

The app checks GitHub on start and on demand: `Check updates` in the sidebar.

- It reads the newest release with its assets, and the newest commit on `main`.
- It compares them with the version and the git commit embedded in this build.
- `Download for this system` saves the matching release asset (the same names as above) to your
  Downloads folder. Linux takes the AppImage, macOS the `.app` zip, Windows the `.exe`.

The app never replaces its own running binary. Close it, then run the installer or copy the new
file over the old one.

## Tool catalog

The full 148-tool catalog lives in [`app/catalog.txt`](app/catalog.txt), grouped into 15 categories
(reverse engineering, pentest, malware analysis, network, OSINT, forensics, crypto, hardware/firmware,
mobile, fuzzing, blue team, cloud/containers, practice environments, tool collections, research orgs).
Entries whose capability is built into the app are badged `built-in` in the UI.

## Native coverage vs. the catalog

Every catalog tool row is badged with the native engine that covers it and opens that engine on
click; `Engine coverage` in the sidebar shows the whole mapping. The engines reimplement the
**core capability** of the tools in Rust: Capstone, Ghidra / radare2 style function discovery,
pefile, LIEF, Detect It Easy, FLOSS, capa, Binwalk, YARA/YARA-X, CyberChef, Hashcat/John, ImHex,
Gitleaks, Wireshark/Zeek (read side), Apktool/JADX (triage), pwntools/Metasploit helpers, Unicorn /
angr style stepping, and Volatility style memory image scanning.

They are focused reimplementations, not drop-in replacements: the disassembler and emulator are
x86/x64 only, YARA is a rule-shape subset, pseudo-C is approximate, the pcap reader handles classic
libpcap and not pcapng, and the emulator covers a documented instruction subset without syscalls.
Nothing in the app scans the network: the network, OSINT and threat-intel rows map to the offline
read side of those tools, on data you already have.

The `Practice environments`, `Tool collections` and `Research orgs` sections are not tools, so they
stay reference links. Any entry keeps a link to its repository, and GitReverse can turn a repo into
a build prompt.

## Scope & safety

Static analysis only - the app never executes the files you open (the hash cracker and XOR tools
are for authorized testing). Use it on software and data you own or are authorised to analyse.

## Legacy

The original Python REA pipeline (`tool/`, `rebuild/`, `src/`) remains in the repository for
reference; the Rust app in `app/` is the current tool. `install/` now installs the release build.

## License

MIT for the `app/` source. The bundled Noto Sans Mono font is under the SIL Open Font License
(see [`app/assets/fonts/NOTICE.txt`](app/assets/fonts/NOTICE.txt)).

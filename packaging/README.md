# Packaging

Release assets are built by `.github/workflows/release.yml` for every `v*` tag.

| Platform | Assets |
| --- | --- |
| Linux | `.AppImage`, `.deb`, `.rpm`, `.tar.gz` |
| Windows | portable `.exe`, per-user NSIS `setup.exe` |
| macOS | `.zip` and `.dmg` for arm64 and x86_64 |
| FreeBSD | `.pkg` and `.tar.gz` |
| OpenBSD / NetBSD | source tarball, built by `install/install.sh` with a Rust toolchain |
| Arch Linux | `packaging/PKGBUILD` |

## Local package builds

```sh
cd app
cargo build --release

# Linux deb/rpm (nfpm)
cd ..
VERSION=1.1.1 nfpm package -f packaging/nfpm.yaml -p deb -t reverse-toolkit-linux-x86_64.deb
VERSION=1.1.1 nfpm package -f packaging/nfpm.yaml -p rpm -t reverse-toolkit-linux-x86_64.rpm

# Windows NSIS (on Windows, with NSIS installed)
makensis /DAPP_EXE=app\target\release\reverse-toolkit.exe ^
  /DOUT_FILE=reverse-toolkit-windows-x86_64-setup.exe ^
  /DICON=app\assets\icon.ico packaging\windows\installer.nsi

# Arch Linux
cd packaging && makepkg -si
```

The macOS DMG and FreeBSD package are assembled by the release workflow because
they need the native packaging tools (`hdiutil`, `pkg create`).

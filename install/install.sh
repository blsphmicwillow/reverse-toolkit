#!/bin/sh
# Reverse Toolkit installer for Linux, macOS and FreeBSD.
# Downloads the release build from GitHub and installs it for the current user.
# Asset names are the ones .github/workflows/release.yml publishes.
set -eu

REPO="blsphmicwillow/reverse-toolkit"
VERSION="latest"
PREFIX=""
FILE=""

usage() {
    cat <<'EOF'
Install Reverse Toolkit from the GitHub release (newest build by default).

  -v, --version TAG   release tag to install (default: latest)
  -p, --prefix DIR    install directory (default: ~/.local/bin on Linux and FreeBSD,
                      ~/Applications on macOS)
  -f, --file PATH     install an already-downloaded build (AppImage/tar.gz/zip)
                      instead of downloading - e.g. the file the in-app updater saved
  -h, --help          show this help

Assets published by the release workflow:
  reverse-toolkit-linux-x86_64.tar.gz
  reverse-toolkit-linux-x86_64.AppImage
  reverse-toolkit-macos-arm64.zip
  reverse-toolkit-macos-x86_64.zip
  reverse-toolkit-freebsd-x86_64.tar.gz
  reverse-toolkit-freebsd-x86_64.pkg
  reverse-toolkit-linux-x86_64.deb
  reverse-toolkit-linux-x86_64.rpm
  reverse-toolkit-macos-arm64.dmg
  reverse-toolkit-macos-x86_64.dmg
  reverse-toolkit-source.tar.gz          (OpenBSD/NetBSD source build)
  reverse-toolkit-windows-x86_64.exe
  reverse-toolkit-windows-x86_64-setup.exe (use install.ps1 on Windows)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -v|--version) VERSION="${2:?missing tag}"; shift 2 ;;
        -p|--prefix) PREFIX="${2:?missing dir}"; shift 2 ;;
        -f|--file) FILE="${2:?missing path}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1"; usage; exit 2 ;;
    esac
done

if [ -z "$FILE" ] && ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    echo "Need curl or wget to download the release."
    exit 1
fi

os="$(uname -s)"
arch="$(uname -m)"
SOURCE_BUILD=0

case "$os" in
    Linux)
        [ "$arch" = "x86_64" ] || { echo "No Linux build for $arch (x86_64 only)."; exit 1; }
        asset="reverse-toolkit-linux-x86_64.tar.gz"
        [ -n "$PREFIX" ] || PREFIX="$HOME/.local/bin"
        ;;
    Darwin)
        case "$arch" in
            arm64|aarch64) asset="reverse-toolkit-macos-arm64.zip" ;;
            x86_64) asset="reverse-toolkit-macos-x86_64.zip" ;;
            *) echo "No macOS build for $arch."; exit 1 ;;
        esac
        [ -n "$PREFIX" ] || PREFIX="$HOME/Applications"
        ;;
    FreeBSD)
        [ "$arch" = "amd64" ] || [ "$arch" = "x86_64" ] || { echo "No FreeBSD build for $arch (x86_64 only)."; exit 1; }
        asset="reverse-toolkit-freebsd-x86_64.tar.gz"
        [ -n "$PREFIX" ] || PREFIX="$HOME/.local/bin"
        ;;
    OpenBSD|NetBSD)
        command -v cargo >/dev/null 2>&1 || { echo "A Rust toolchain is required to build on $os."; exit 1; }
        asset="reverse-toolkit-source.tar.gz"
        SOURCE_BUILD=1
        [ -n "$PREFIX" ] || PREFIX="$HOME/.local/bin"
        ;;
    *)
        echo "Unsupported system: $os. On Windows run install/install.ps1."
        exit 1
        ;;
esac

tmp="$(mktemp -d 2>/dev/null || mktemp -d -t reverse-toolkit)"
trap 'rm -rf "$tmp"' EXIT INT TERM

# Source of the build: an already-downloaded file, or the newest release.
if [ -n "$FILE" ]; then
    [ -f "$FILE" ] || { echo "No such file: $FILE"; exit 1; }
    src="$FILE"
    echo "Installing from $src"
else
    if [ "$VERSION" = "latest" ]; then
        url="https://github.com/$REPO/releases/latest/download/$asset"
    else
        url="https://github.com/$REPO/releases/download/$VERSION/$asset"
    fi
    echo "Downloading $asset"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 --progress-bar -o "$tmp/$asset" "$url"
    else
        wget -O "$tmp/$asset" "$url"
    fi
    src="$tmp/$asset"
fi

mkdir -p "$PREFIX"

if [ "$SOURCE_BUILD" = 1 ]; then
    echo "Building from source on $os"
    tar xzf "$src" -C "$tmp"
    dir="$(find "$tmp" -maxdepth 1 -type d -name 'reverse-toolkit-*' | head -1)"
    [ -n "$dir" ] || { echo "Source archive layout not recognized."; exit 1; }
    (cd "$dir/app" && cargo build --release --locked)
    install -m 0755 "$dir/app/target/release/reverse-toolkit" "$PREFIX/reverse-toolkit"
    echo "Installed: $PREFIX/reverse-toolkit"
    case ":$PATH:" in
        *":$PREFIX:"*) ;;
        *) echo "Add $PREFIX to PATH to run it from any shell." ;;
    esac
    exit 0
fi

# Install by file type so a downloaded AppImage, tarball or macOS zip all work.
case "$src" in
    *.AppImage)
        echo "Installing AppImage into $PREFIX"
        install -m 0755 "$src" "$PREFIX/reverse-toolkit"
        target="$PREFIX/reverse-toolkit"
        ;;
    *.zip)
        echo "Installing Reverse Toolkit.app into $PREFIX"
        rm -rf "$PREFIX/Reverse Toolkit.app"
        ditto -x -k "$src" "$PREFIX" 2>/dev/null || unzip -q -o "$src" -d "$PREFIX"
        target="$PREFIX/Reverse Toolkit.app"
        xattr -dr com.apple.quarantine "$target" 2>/dev/null || true
        ;;
    *.tar.gz|*.tgz)
        echo "Installing reverse-toolkit into $PREFIX"
        tar xzf "$src" -C "$tmp"
        install -m 0755 "$tmp/reverse-toolkit" "$PREFIX/reverse-toolkit"
        target="$PREFIX/reverse-toolkit"
        ;;
    *)
        echo "Installing reverse-toolkit into $PREFIX"
        install -m 0755 "$src" "$PREFIX/reverse-toolkit"
        target="$PREFIX/reverse-toolkit"
        ;;
esac

if [ "$os" = "Linux" ] && [ "$PREFIX" = "$HOME/.local/bin" ]; then
    apps="$HOME/.local/share/applications"
    mkdir -p "$apps"
    cat > "$apps/reverse-toolkit.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Reverse Toolkit
Comment=Native reverse engineering and security toolkit
Exec=$target
Icon=reverse-toolkit
Categories=Development;Security;
Terminal=false
EOF
    echo "Menu entry: $apps/reverse-toolkit.desktop"
fi

echo "Installed: $target"
case ":$PATH:" in
    *":$PREFIX:"*) ;;
    *) echo "Add $PREFIX to PATH to run it from any shell." ;;
esac

#!/bin/sh
# Reverse Toolkit installer for Linux, macOS and FreeBSD.
# Downloads the release build from GitHub and installs it for the current user.
# Asset names are the ones .github/workflows/release.yml publishes.
set -eu

REPO="blsphmicwillow/reverse-toolkit"
VERSION="latest"
PREFIX=""

usage() {
    cat <<'EOF'
Install Reverse Toolkit from the GitHub release.

  -v, --version TAG   release tag to install (default: latest)
  -p, --prefix DIR    install directory (default: ~/.local/bin on Linux and FreeBSD,
                      ~/Applications on macOS)
  -h, --help          show this help

Assets published by the release workflow:
  reverse-toolkit-linux-x86_64.tar.gz
  reverse-toolkit-linux-x86_64.AppImage
  reverse-toolkit-macos-arm64.zip
  reverse-toolkit-macos-x86_64.zip
  reverse-toolkit-freebsd-x86_64.tar.gz
  reverse-toolkit-windows-x86_64.exe     (use install.ps1 on Windows)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -v|--version) VERSION="${2:?missing tag}"; shift 2 ;;
        -p|--prefix) PREFIX="${2:?missing dir}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1"; usage; exit 2 ;;
    esac
done

if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    echo "Need curl or wget to download the release."
    exit 1
fi

os="$(uname -s)"
arch="$(uname -m)"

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
    *)
        echo "Unsupported system: $os. On Windows run install/install.ps1."
        exit 1
        ;;
esac

if [ "$VERSION" = "latest" ]; then
    url="https://github.com/$REPO/releases/latest/download/$asset"
else
    url="https://github.com/$REPO/releases/download/$VERSION/$asset"
fi

tmp="$(mktemp -d 2>/dev/null || mktemp -d -t reverse-toolkit)"
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "Downloading $asset"
if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 --progress-bar -o "$tmp/$asset" "$url"
else
    wget -O "$tmp/$asset" "$url"
fi

mkdir -p "$PREFIX"

if [ "$os" = "Darwin" ]; then
    echo "Installing Reverse Toolkit.app into $PREFIX"
    rm -rf "$PREFIX/Reverse Toolkit.app"
    ditto -x -k "$tmp/$asset" "$PREFIX" 2>/dev/null || unzip -q -o "$tmp/$asset" -d "$PREFIX"
    target="$PREFIX/Reverse Toolkit.app"
    xattr -dr com.apple.quarantine "$target" 2>/dev/null || true
else
    echo "Installing reverse-toolkit into $PREFIX"
    tar xzf "$tmp/$asset" -C "$tmp"
    install -m 0755 "$tmp/reverse-toolkit" "$PREFIX/reverse-toolkit"
    target="$PREFIX/reverse-toolkit"
fi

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

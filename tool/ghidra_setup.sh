#!/bin/sh
# Reverse Toolkit (REA) — automatic Ghidra headless setup
# usage: tool/ghidra_setup.sh <binary_or_jar> <project_dir>
set -e
if [ -z "$1" ] || [ -z "$2" ]; then
  echo "usage: $0 <binary_or_jar> <project_dir>"
  exit 2
fi
GHIDRA_HOME="${GHIDRA_HOME:-$HOME/ghidra}"
command -v ghidra >/dev/null 2>&1 || { echo "Ghidra not found on PATH; install Ghidra and retry."; exit 1; }
mkdir -p "$2"
ghidra -processAll "$1" -projectPath "$2" -analysisTimeout 300 -saveProject "$2/ghidra-project"
echo "Ghidra headless analysis complete: $2/ghidra-project"

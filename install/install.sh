#!/bin/sh
# EgeberkCraft Rebuild Tool - install (Linux / macOS)
set -eu
echo "Checking Java 17..."
java -version 2>&1 | grep -q 'version "17' || { echo "Java 17 required"; exit 1; }
echo "Checking python3 + cryptography..."
python3 -c "import cryptography" 2>/dev/null || { echo "pip install cryptography"; exit 1; }
echo "OK. Tool ready."
echo "Next: unzip sample, run rebuild/rebuild_vault.py and rebuild_injector.py."

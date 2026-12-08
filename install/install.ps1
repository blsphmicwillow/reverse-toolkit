# EgeberkCraft Rebuild Tool - install (Windows PowerShell)
Write-Host "Checking Java 17..."
java -version 2>&1 | Out-String | ForEach-Object { if ($_ -match 'version "17') { Write-Host 'OK' } else { Write-Host 'Java 17 required'; exit 1 } }
Write-Host "Checking python3 + cryptography..."
python3 -c "import cryptography" 2>$null
if ($LASTEXITCODE -ne 0) { Write-Host "pip install cryptography"; exit 1 }
Write-Host "OK. Tool ready."
Write-Host "Next: unzip sample, run rebuild\rebuild_vault.py and rebuild\rebuild_injector.py."

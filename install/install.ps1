# Reverse Toolkit installer for Windows.
# Downloads the per-user NSIS setup from the GitHub release and runs it silently.
param(
    [string]$Version = "latest",
    [string]$File = ""
)

$ErrorActionPreference = "Stop"
$repo = "blsphmicwillow/reverse-toolkit"
$asset = "reverse-toolkit-windows-x86_64-setup.exe"
$tmp = Join-Path $env:TEMP ("reverse-toolkit-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    if ($File) {
        if (-not (Test-Path $File)) { throw "No such file: $File" }
        $setup = (Resolve-Path $File).Path
    } else {
        $url = if ($Version -eq "latest") {
            "https://github.com/$repo/releases/latest/download/$asset"
        } else {
            "https://github.com/$repo/releases/download/$Version/$asset"
        }
        $setup = Join-Path $tmp $asset
        Write-Host "Downloading $asset"
        Invoke-WebRequest -Uri $url -OutFile $setup -UseBasicParsing
    }
    Write-Host "Running installer"
    $p = Start-Process -FilePath $setup -ArgumentList "/S" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Installer exited with code $($p.ExitCode)" }
    Write-Host "Installed to $env:LOCALAPPDATA\Reverse Toolkit"
    Write-Host "Launch it from the Start Menu or Desktop shortcut."
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

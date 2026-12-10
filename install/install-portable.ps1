# Reverse Toolkit installer for Windows.
# Downloads the release build from GitHub and installs it for the current user.
# The asset name is the one .github/workflows/release.yml publishes.
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\ReverseToolkit",
    [string]$File = "",
    [switch]$NoShortcut
)

$ErrorActionPreference = "Stop"
$Repo = "blsphmicwillow/reverse-toolkit"
$Asset = "reverse-toolkit-windows-x86_64.exe"

if ($env:PROCESSOR_ARCHITECTURE -notin @("AMD64", "x86")) {
    throw "No Windows build for $env:PROCESSOR_ARCHITECTURE (x86_64 only)."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$Exe = Join-Path $InstallDir "reverse-toolkit.exe"

if ($File -ne "") {
    if (-not (Test-Path $File)) { throw "No such file: $File" }
    Write-Host "Installing from $File"
    Copy-Item -Path $File -Destination $Exe -Force
} else {
    if ($Version -eq "latest") {
        $Url = "https://github.com/$Repo/releases/latest/download/$Asset"
    } else {
        $Url = "https://github.com/$Repo/releases/download/$Version/$Asset"
    }
    Write-Host "Downloading $Asset"
    Invoke-WebRequest -Uri $Url -OutFile $Exe -UseBasicParsing
}

if (-not (Test-Path $Exe)) {
    throw "Install failed: no binary at $Exe"
}

if (-not $NoShortcut) {
    $StartMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    New-Item -ItemType Directory -Force -Path $StartMenu | Out-Null
    $Link = Join-Path $StartMenu "Reverse Toolkit.lnk"
    $Shell = New-Object -ComObject WScript.Shell
    $Shortcut = $Shell.CreateShortcut($Link)
    $Shortcut.TargetPath = $Exe
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.Description = "Reverse Toolkit"
    $Shortcut.Save()
    Write-Host "Start menu shortcut: $Link"
}

Write-Host "Installed: $Exe"
Write-Host "Run it with: `"$Exe`""

; Reverse Toolkit per-user Windows installer.
; Build with:
;   makensis /DAPP_EXE=<absolute path> /DOUT_FILE=<absolute path> /DICON=<absolute path> installer.nsi
Unicode true
!include "MUI2.nsh"

!ifndef APP_EXE
  !define APP_EXE "reverse-toolkit.exe"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "reverse-toolkit-windows-x86_64-setup.exe"
!endif
!ifndef ICON
  !define ICON "..\..\app\assets\icon.ico"
!endif
!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "1.1.5"
!endif

Name "Reverse Toolkit"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\Reverse Toolkit"
InstallDirRegKey HKCU "Software\Reverse Toolkit" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ABORTWARNING
!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

VIProductVersion "${PRODUCT_VERSION}.0"
VIAddVersionKey "ProductName" "Reverse Toolkit"
VIAddVersionKey "FileDescription" "Native reverse engineering and security toolkit"
VIAddVersionKey "FileVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "LegalCopyright" "MIT"

Section "Reverse Toolkit" SecMain
  SetOutPath "$INSTDIR"
  File "${APP_EXE}"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateDirectory "$SMPROGRAMS\Reverse Toolkit"
  CreateShortcut "$SMPROGRAMS\Reverse Toolkit\Reverse Toolkit.lnk" "$INSTDIR\reverse-toolkit.exe"
  CreateShortcut "$DESKTOP\Reverse Toolkit.lnk" "$INSTDIR\reverse-toolkit.exe"
  WriteRegStr HKCU "Software\Reverse Toolkit" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Reverse Toolkit" "DisplayName" "Reverse Toolkit"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Reverse Toolkit" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Reverse Toolkit" "Publisher" "blsphmicwillow"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Reverse Toolkit" "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Reverse Toolkit" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Reverse Toolkit" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\reverse-toolkit.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Reverse Toolkit\Reverse Toolkit.lnk"
  RMDir "$SMPROGRAMS\Reverse Toolkit"
  Delete "$DESKTOP\Reverse Toolkit.lnk"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Reverse Toolkit"
  DeleteRegKey HKCU "Software\Reverse Toolkit"
SectionEnd

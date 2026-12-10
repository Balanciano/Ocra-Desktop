Unicode True
RequestExecutionLevel user
SetCompressor zlib
CRCCheck force

!include "MUI2.nsh"
!include "FileFunc.nsh"

!ifndef OCRA_DEFAULT_DIR
  !define OCRA_DEFAULT_DIR "$LOCALAPPDATA\Ocra"
!endif
!ifndef OCRA_REGISTRY_KEY
  !define OCRA_REGISTRY_KEY "Software\Ocra"
!endif
!ifndef OCRA_LINK_COMMAND_KEY
  !define OCRA_LINK_COMMAND_KEY "Software\Classes\ocra\shell\open\command"
!endif

Name "Ocra"
OutFile "${OUTPUT_EXE}"
InstallDir ""
Icon "${OCRA_ICON}"
VIProductVersion "${OCRA_VERSION}.0"
VIAddVersionKey "ProductName" "Ocra"
VIAddVersionKey "FileDescription" "Ocra Windows setup"
VIAddVersionKey "FileVersion" "${OCRA_VERSION}"
VIAddVersionKey "ProductVersion" "${OCRA_VERSION}"
VIAddVersionKey "LegalCopyright" "Ocra contributors"

!define MUI_DIRECTORYPAGE_TEXT_TOP "Choose a folder for Ocra and its runtime files."
!define MUI_FINISHPAGE_RUN "$INSTDIR\Ocra.exe"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

; Test $0 without selecting retired per-build folders under the default root.
Function IsLegacyDirectory
  GetFullPathName $2 "$0"
  ${GetParent} "$2" $1
  StrCmp $1 "${OCRA_DEFAULT_DIR}" 0 normal
  ${GetFileName} "$2" $1
  System::Call 'shlwapi::PathMatchSpecW(w r1, w "app-????????") i .r1'
  Return
  normal:
  StrCpy $1 0
FunctionEnd

Function UseExistingInstall
  StrCmp $0 "" done
  Call IsLegacyDirectory
  StrCmp $1 0 0 done
  IfFileExists "$0\Ocra.exe" 0 done
  IfFileExists "$0\OcraRuntime.exe" 0 done
  StrCpy $INSTDIR "$0"
  done:
FunctionEnd

Function .onInit
  ; Keep an explicit /D override supplied by Windows setup callers.
  StrCmp $INSTDIR "" +2
  Return

  ; In-app setup runs alongside an existing installation.
  StrCpy $0 "$EXEDIR"
  Call UseExistingInstall
  StrCmp $INSTDIR "" +2
  Return
  ReadRegStr $0 HKCU "${OCRA_REGISTRY_KEY}" "InstallLocation"
  Call UseExistingInstall
  StrCmp $INSTDIR "" +2
  Return

  ; Previous setups registered a quoted launcher path for group invite links.
  ReadRegStr $0 HKCU "${OCRA_LINK_COMMAND_KEY}" ""
  StrCpy $1 $0 1
  StrCmp $1 '$\"' 0 defaultPath
  StrCpy $1 $0 18 -18
  StrCmp $1 '\Ocra.exe$\" -- $\"%1$\"' 0 defaultPath
  StrCpy $0 $0 -18 1
  Call UseExistingInstall
  StrCmp $INSTDIR "" +2
  Return

  defaultPath:
  StrCpy $0 "${OCRA_DEFAULT_DIR}"
  Call UseExistingInstall
  StrCmp $INSTDIR "" 0 selected
  StrCpy $0 "${OCRA_DEFAULT_DIR}\Ocra"
  Call UseExistingInstall
  StrCmp $INSTDIR "" 0 selected
  StrCpy $INSTDIR "${OCRA_DEFAULT_DIR}"
  selected:
FunctionEnd

Function .onVerifyInstDir
  StrCpy $0 "$INSTDIR"
  Call IsLegacyDirectory
  StrCmp $1 0 +2
  Abort
FunctionEnd

Section "Ocra"
  StrCpy $0 "$INSTDIR"
  Call IsLegacyDirectory
  StrCmp $1 0 +3
  SetErrorLevel 1
  Abort "Choose the Ocra folder instead of a retired app folder."

  IfFileExists "$INSTDIR\OcraRuntime.exe" 0 extract
  System::Call 'kernel32::CreateFileW(w "$INSTDIR\OcraRuntime.exe", i 0x40000000, i 0, p 0, i 3, i 0x00200000, p 0) p .r0'
  IntCmp $0 -1 failed
  System::Call 'kernel32::CloseHandle(p r0)'

  extract:
  SetOutPath "$INSTDIR"
  SetOverwrite on
  ClearErrors
  File /r "${PACKAGE_DIR}\*"
  IfErrors failed
  IfSilent cleanup
  WriteRegStr HKCU "${OCRA_REGISTRY_KEY}" "InstallLocation" "$INSTDIR"
  CreateShortcut "$SMPROGRAMS\Ocra.lnk" "$INSTDIR\Ocra.exe"
  WriteRegStr HKCU "Software\Classes\ocra" "" "URL:Ocra Group Invitation"
  WriteRegStr HKCU "Software\Classes\ocra" "URL Protocol" ""
  WriteRegStr HKCU "${OCRA_LINK_COMMAND_KEY}" "" '$\"$INSTDIR\Ocra.exe$\" -- $\"%1$\"'
  cleanup:
  ; Let setup exit first so its own downloaded executable can be removed.
  System::Call 'kernel32::GetCurrentProcessId() i .r0'
  Exec '"$INSTDIR\Ocra.exe" --ocra-install-cleanup $0'
  Goto done
  failed:
  SetErrorLevel 1
  Abort "Windows could not replace all Ocra files. Close Ocra and run setup again."
  done:
SectionEnd

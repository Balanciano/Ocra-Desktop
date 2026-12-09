Unicode True
RequestExecutionLevel user
SetCompressor zlib
CRCCheck force

!include "MUI2.nsh"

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

!macro UseOcraInstall candidate
  IfFileExists "${candidate}\Ocra.exe" 0 +4
  IfFileExists "${candidate}\OcraRuntime.exe" 0 +3
  StrCpy $INSTDIR "${candidate}"
  Return
!macroend

Function .onInit
  ; Keep an explicit /D override supplied by Windows setup callers.
  StrCmp $INSTDIR "" +2
  Return

  ; In-app updates are downloaded alongside the running installation.
  !insertmacro UseOcraInstall "$EXEDIR"
  ReadRegStr $0 HKCU "Software\Ocra" "InstallLocation"
  StrCmp $0 "" legacy
  !insertmacro UseOcraInstall "$0"

  legacy:
  ; Previous setups registered a quoted launcher path for group invite links.
  ReadRegStr $0 HKCU "Software\Classes\ocra\shell\open\command" ""
  StrCpy $1 $0 1
  StrCmp $1 '$\"' 0 fresh
  StrCpy $1 $0 18 -18
  StrCmp $1 '\Ocra.exe$\" -- $\"%1$\"' 0 fresh
  StrCpy $0 $0 -18 1
  StrCmp $0 "" fresh
  !insertmacro UseOcraInstall "$0"

  fresh:
  StrCpy $INSTDIR "$LOCALAPPDATA\Ocra"
FunctionEnd

Section "Ocra"
  SetOutPath "$INSTDIR"
  SetOverwrite on
  File /r "${PACKAGE_DIR}\*"
  IfSilent done
  WriteRegStr HKCU "Software\Ocra" "InstallLocation" "$INSTDIR"
  CreateShortcut "$SMPROGRAMS\Ocra.lnk" "$INSTDIR\Ocra.exe"
  WriteRegStr HKCU "Software\Classes\ocra" "" "URL:Ocra Group Invitation"
  WriteRegStr HKCU "Software\Classes\ocra" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\ocra\shell\open\command" "" '$\"$INSTDIR\Ocra.exe$\" -- $\"%1$\"'
  done:
SectionEnd

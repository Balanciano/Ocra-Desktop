Unicode True
RequestExecutionLevel user
SetCompressor zlib
CRCCheck force

!include "MUI2.nsh"

Name "Ocra"
OutFile "${OUTPUT_EXE}"
InstallDir "$LOCALAPPDATA\Ocra\app-${BUILD_ID}"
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

Section "Ocra"
  SetOutPath "$INSTDIR"
  SetOverwrite on
  File /r "${PACKAGE_DIR}\*"
  IfSilent done
  CreateShortcut "$SMPROGRAMS\Ocra.lnk" "$INSTDIR\Ocra.exe"
  WriteRegStr HKCU "Software\Classes\ocra" "" "URL:Ocra Group Invitation"
  WriteRegStr HKCU "Software\Classes\ocra" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\ocra\shell\open\command" "" '$\"$INSTDIR\Ocra.exe$\" -- $\"%1$\"'
  done:
SectionEnd

Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "Sections.nsh"
!include "x64.nsh"

!define APP_NAME "Parakh"
!define APP_VERSION "0.1.0"
!define PRODUCT_ROOT "${__FILEDIR__}\.."
!define APP_BINARY "${PRODUCT_ROOT}\app\desktop\bin\parakh.exe"
!define WORKER_BINARY "${PRODUCT_ROOT}\app\desktop\bin\parakh-worker.exe"
!define WEBVIEW_BOOTSTRAPPER "${PRODUCT_ROOT}\app\desktop\build\windows\nsis\MicrosoftEdgeWebview2Setup.exe"

Name "${APP_NAME}"
Caption "Install ${APP_NAME}"
OutFile "${PRODUCT_ROOT}\app\desktop\bin\Parakh-${APP_VERSION}-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\${APP_NAME}"
InstallDirRegKey HKCU "Software\Ashrexon\Parakh" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID zlib
ShowInstDetails show
ShowUnInstDetails show

VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "FileDescription" "${APP_NAME} per-user installer"
VIAddVersionKey "LegalCopyright" "Copyright 2026 Ashrexon"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "WebView2 Runtime" SEC_WEBVIEW2
  SectionIn RO
  SetOutPath "$PLUGINSDIR\ParakhWebView2"
  File "${WEBVIEW_BOOTSTRAPPER}"
  ExecWait '"$PLUGINSDIR\ParakhWebView2\MicrosoftEdgeWebview2Setup.exe" /silent /install' $0
  ${If} $0 != 0
  ${AndIf} $0 != 3010
    MessageBox MB_ICONSTOP "The WebView2 runtime could not be installed (code $0)."
    Abort
  ${EndIf}
SectionEnd

Section "Parakh" SEC_APP
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "${APP_BINARY}"
  File "${WORKER_BINARY}"
  File /oname=LICENSE.txt "${PRODUCT_ROOT}\LICENSE"
  File /oname=THIRD_PARTY_NOTICES.md "${PRODUCT_ROOT}\THIRD_PARTY_NOTICES.md"
  File /oname=USER_GUIDE.md "${PRODUCT_ROOT}\docs\USER_GUIDE.md"
  WriteRegStr HKCU "Software\Ashrexon\Parakh" "InstallDir" "$INSTDIR"
  CreateDirectory "$SMPROGRAMS\Parakh"
  CreateShortcut "$SMPROGRAMS\Parakh\Parakh.lnk" "$INSTDIR\parakh.exe"
  CreateShortcut "$SMPROGRAMS\Parakh\Uninstall Parakh.lnk" "$INSTDIR\Uninstall.exe"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section /o "Start Parakh quietly when I sign in to Windows" SEC_STARTUP
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Parakh" "$\"$INSTDIR\parakh.exe$\" --background"
SectionEnd

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Parakh currently requires 64-bit Windows."
    Abort
  ${EndIf}

  ${GetParameters} $R0
  ${GetOptions} $R0 "/PARAKHSTARTUP=" $R1
  IfErrors startup_option_done
  StrCmp $R1 "1" 0 startup_option_done
  SectionSetFlags ${SEC_STARTUP} ${SF_SELECTED}
startup_option_done:
  ClearErrors
FunctionEnd

Section "Uninstall"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Parakh"
  Delete "$SMPROGRAMS\Parakh\Parakh.lnk"
  Delete "$SMPROGRAMS\Parakh\Uninstall Parakh.lnk"
  RMDir "$SMPROGRAMS\Parakh"
  Delete "$INSTDIR\parakh.exe"
  Delete "$INSTDIR\parakh-worker.exe"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\USER_GUIDE.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Ashrexon\Parakh"
SectionEnd

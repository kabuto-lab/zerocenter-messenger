; Installer for the current user, no administrator rights. Built by build-installer.ps1.
; Needs: APP, CRT, ICON, OUT, VERSION, NUMERIC, CODE; optional WV2.
Unicode true
; test-installer.ps1 uses another ID, so a test never touches an installed ME55.
!ifndef ID
  !define ID "ME55"
!endif
; Name under which Windows shows notifications and groups windows. The same as
; `APP` in src/gui/windows_notify.rs.
!ifndef AUMID
  !define AUMID "network.me55.app"
!endif
!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "LogicLib.nsh"
!include "Win\COM.nsh"
!include "Win\Propkey.nsh"
Name "ME55"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\${ID}"
RequestExecutionLevel user
SetCompressor /SOLID lzma
; Time stamps of the build machine would make every installer different.
SetDateSave off
BrandingText "ME55 ${VERSION}"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${ID}"
!define WV "Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_FINISHPAGE_RUN "$INSTDIR\ME55AGUI.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Запустить ME55"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"
VIProductVersion "${NUMERIC}"
VIAddVersionKey /LANG=1049 "ProductName" "ME55"
VIAddVersionKey /LANG=1049 "FileDescription" "Установка ME55"
VIAddVersionKey /LANG=1049 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "LegalCopyright" "ME55"

; An open program cannot be replaced. After an in-app update it is just closing,
; so wait quietly for ten seconds before asking.
!macro WaitForExit UN
Function ${UN}WaitForExit
  StrCpy $1 0
  retry:
  IfFileExists "$INSTDIR\ME55AGUI.exe" 0 free
  ClearErrors
  FileOpen $0 "$INSTDIR\ME55AGUI.exe" a
  ${IfNot} ${Errors}
    FileClose $0
    Goto free
  ${EndIf}
  IntOp $1 $1 + 1
  ${If} $1 < 20
    Sleep 500
    Goto retry
  ${EndIf}
  MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "ME55 сейчас открыт. Закройте его и нажмите Повторить." /SD IDCANCEL IDRETRY again
  SetErrorLevel 2
  Abort "ME55 открыт, файлы не изменены."
  again:
  StrCpy $1 0
  Goto retry
  free:
FunctionEnd
!macroend
!insertmacro WaitForExit ""
!insertmacro WaitForExit "un."

; NSIS cannot put this name on a shortcut by itself. Without it the shortcut still
; opens the program, so a failure does not stop the installation.
Function NameShortcut
  !insertmacro ComHlpr_CreateInProcInstance ${CLSID_ShellLink} ${IID_IShellLink} r0 ""
  ${If} $0 P<> 0
    ${IUnknown::QueryInterface} $0 '("${IID_IPersistFile}", .r1)'
    ${If} $1 P<> 0
      ${IPersistFile::Load} $1 '("$SMPROGRAMS\${ID}.lnk", ${STGM_READWRITE})'
      ${IUnknown::QueryInterface} $0 '("${IID_IPropertyStore}", .r2)'
      ${If} $2 P<> 0
        System::Call 'oleaut32::SysAllocString(w "${AUMID}")p.r3'
        System::Call '*${SYSSTRUCT_PROPERTYKEY}(${PKEY_AppUserModel_ID})p.r4'
        System::Call '*${SYSSTRUCT_PROPVARIANT}(${VT_BSTR},,&i4 $3)p.r5'
        ${IPropertyStore::SetValue} $2 '($4,$5)'
        ${IPropertyStore::Commit} $2 ""
        ${IPersistFile::Save} $1 '("$SMPROGRAMS\${ID}.lnk", 1)'
        System::Call 'oleaut32::SysFreeString(p r3)'
        System::Free $4
        System::Free $5
        ${IUnknown::Release} $2 ""
      ${EndIf}
      ${IUnknown::Release} $1 ""
    ${EndIf}
    ${IUnknown::Release} $0 ""
  ${EndIf}
FunctionEnd

Function .onInit
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "Нужна 64-битная Windows 10 или 11." /SD IDOK
    SetErrorLevel 3
    Abort
  ${EndIf}
  ; An older version cannot open data already changed by a newer one.
  ReadRegDWORD $0 HKCU "${UNKEY}" "VersionCode"
  ${If} $0 > ${CODE}
    ReadRegStr $1 HKCU "${UNKEY}" "DisplayVersion"
    MessageBox MB_ICONSTOP "Уже установлена более новая версия ME55: $1.$\r$\n$\r$\nУстановить поверх неё ${VERSION} нельзя: старая версия может не открыть переписку." /SD IDOK
    SetErrorLevel 4
    Abort
  ${EndIf}
  ${If} ${FileExists} "$LOCALAPPDATA\ME55\*.*"
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "На этом компьютере уже есть профиль ME55. Установка его не меняет, переписка останется.$\r$\n$\r$\nЕсли профиль сделан версией старше 1.0.0, новая при первом запуске предложит сохранить его копию: старая после этого его больше не откроет.$\r$\n$\r$\nПродолжить установку?" /SD IDOK IDOK go
    Abort
    go:
  ${EndIf}
FunctionEnd

Section "ME55"
  Call WaitForExit
  SetOutPath "$INSTDIR"
  ClearErrors
  File "${APP}"
  File "${CRT}\msvcp140.dll"
  File "${CRT}\vcruntime140.dll"
  File "${CRT}\vcruntime140_1.dll"
  ${If} ${Errors}
    SetErrorLevel 5
    Abort "Не удалось записать файлы программы."
  ${EndIf}
!ifdef WV2
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\${WV}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    ReadRegStr $0 HKCU "Software\${WV}" "pv"
  ${EndIf}
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    DetailPrint "Устанавливается Microsoft WebView2, нужен интернет"
    InitPluginsDir
    File "/oname=$PLUGINSDIR\wv2.exe" "${WV2}"
    ExecWait '"$PLUGINSDIR\wv2.exe" /silent /install' $1
    ${If} $1 != 0
      MessageBox MB_ICONEXCLAMATION "Не удалось установить Microsoft WebView2 (код $1). Без него ME55 не откроется. Проверьте интернет и запустите установку ещё раз." /SD IDOK
    ${EndIf}
  ${EndIf}
!endif
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\${ID}.lnk" "$INSTDIR\ME55AGUI.exe"
  Call NameShortcut
  WriteRegStr HKCU "${UNKEY}" "DisplayName" "${ID}"
  WriteRegStr HKCU "${UNKEY}" "DisplayVersion" "${VERSION}"
  WriteRegDWORD HKCU "${UNKEY}" "VersionCode" ${CODE}
  WriteRegStr HKCU "${UNKEY}" "Publisher" "ME55"
  WriteRegStr HKCU "${UNKEY}" "DisplayIcon" "$INSTDIR\ME55AGUI.exe"
  WriteRegStr HKCU "${UNKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKCU "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNKEY}" "NoRepair" 1
SectionEnd

; Переписка лежит в $LOCALAPPDATA\ME55 и при удалении программы остаётся.
Section "Uninstall"
  Call un.WaitForExit
  Delete "$INSTDIR\ME55AGUI.exe"
  Delete "$INSTDIR\msvcp140.dll"
  Delete "$INSTDIR\vcruntime140.dll"
  Delete "$INSTDIR\vcruntime140_1.dll"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\${ID}.lnk"
  DeleteRegKey HKCU "${UNKEY}"
  ; The program writes its name here to show notifications.
  DeleteRegKey HKCU "Software\Classes\AppUserModelId\${AUMID}"
SectionEnd

# Skynet Desktop -- install-time capability provisioning.
#
# The exact app.asar member set remains unchanged.  The two connectors are
# electron-builder extraResources under $INSTDIR\resources\capabilities; the
# release gate separately pins their source paths, SHA-256 values, packaged
# bytes, installed bytes, and live smoke results.

!include "LogicLib.nsh"
!include "x64.nsh"

!define SKYNET_CAPABILITY_ROOT "$INSTDIR\resources\capabilities"
!define SKYNET_ATTACH_ROOT "$LOCALAPPDATA\Skynet\ChromeAttach"
!define SKYNET_ATTACH_PROFILE "${SKYNET_ATTACH_ROOT}\Active"
!define SKYNET_PIPE_ROOT "$LOCALAPPDATA\Skynet\ChromePipe"
!define SKYNET_CDP_CONNECTOR "${SKYNET_CAPABILITY_ROOT}\chrome_cdp.py"
!define SKYNET_PIPE_CONNECTOR "${SKYNET_CAPABILITY_ROOT}\chrome_cdp_pipe.cjs"
!define SKYNET_PILLOW_VERSION "12.3.0"
!define SKYNET_CONNECTOR_SHA256 "efa5aff2aa3426c0ba127110825cce9629aaeb7d5569264dc78db26c1fb5a97b"
!define SKYNET_PIPE_CONNECTOR_SHA256 "f2ec4105e60ac5f770431873f8ec059653074e23cc36703a586cd9612a49e352"

!macro SkynetAbortInstall MESSAGE
  MessageBox MB_ICONSTOP|MB_OK "${MESSAGE}"
  SetErrorLevel 2
  Abort
!macroend

!macro customInstall
  WriteRegStr SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" "InstallLocation" "$INSTDIR"

  # Vision means full decoder execution, not PNG-header inspection.  Provision
  # Pillow through the OS-managed Python and then force pixel loading with
  # Image.load().  This avoids embedding an unpatched CPython/OpenSSL/zlib/expat
  # stack and preserves normal CA/TLS handling.  The two connector resources add
  # 75,417 bytes (73.65 KiB); Pillow 12.3.0 occupies 16,158,000 bytes (~15.41 MiB) after
  # installation on the measured Python 3.13 host.
  SearchPath $R0 "python.exe"
  ${If} $R0 == ""
    # Bootstrap the official per-user CPython via the Windows package manager,
    # instead of embedding a runtime whose OpenSSL/zlib/expat CVEs and CA store
    # Skynet would otherwise own.  This remains one assisted installer run.
    SearchPath $R5 "winget.exe"
    ${If} $R5 == ""
      !insertmacro SkynetAbortInstall "Python is absent and Windows Package Manager is unavailable; vision cannot be provisioned safely."
    ${EndIf}
    nsExec::ExecToStack `"$R5" install --exact --id Python.Python.3.13 --scope user --silent --disable-interactivity --accept-source-agreements --accept-package-agreements`
    Pop $R1
    Pop $R2
    ${If} $R1 != 0
      !insertmacro SkynetAbortInstall "Windows Package Manager could not install the official per-user Python 3.13 runtime."
    ${EndIf}
    ${If} ${FileExists} "$LOCALAPPDATA\Programs\Python\Python313\python.exe"
      StrCpy $R0 "$LOCALAPPDATA\Programs\Python\Python313\python.exe"
    ${EndIf}
    ${If} $R0 == ""
      !insertmacro SkynetAbortInstall "Python installation completed without a verifiable per-user executable."
    ${EndIf}
  ${EndIf}

  nsExec::ExecToStack `"$R0" -c "import PIL;from PIL import Image;import io,base64;im=Image.open(io.BytesIO(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==')));im.load();assert PIL.__version__=='${SKYNET_PILLOW_VERSION}' and im.size==(1,1)"`
  Pop $R1
  Pop $R2
  ${If} $R1 != 0
    nsExec::ExecToStack `"$R0" -m pip install --disable-pip-version-check --no-input --only-binary=:all: --user --upgrade "Pillow==${SKYNET_PILLOW_VERSION}"`
    Pop $R1
    Pop $R2
    ${If} $R1 != 0
      !insertmacro SkynetAbortInstall "Skynet could not provision Pillow ${SKYNET_PILLOW_VERSION}; vision remains unavailable."
    ${EndIf}
  ${EndIf}
  nsExec::ExecToStack `"$R0" -c "import PIL;from PIL import Image;import io,base64;im=Image.open(io.BytesIO(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==')));im.load();assert PIL.__version__=='${SKYNET_PILLOW_VERSION}' and im.size==(1,1)"`
  Pop $R1
  Pop $R2
  ${If} $R1 != 0
    !insertmacro SkynetAbortInstall "Pillow installed but the required pixel-decode proof failed."
  ${EndIf}

  ${IfNot} ${FileExists} "${SKYNET_CDP_CONNECTOR}"
    !insertmacro SkynetAbortInstall "The exact TCP CDP connector is missing from installer resources."
  ${EndIf}
  ${IfNot} ${FileExists} "${SKYNET_PIPE_CONNECTOR}"
    !insertmacro SkynetAbortInstall "The exact pipe CDP connector is missing from installer resources."
  ${EndIf}

  StrCpy $R2 ""
  ${If} ${RunningX64}
    ${If} ${FileExists} "$PROGRAMFILES64\Google\Chrome\Application\chrome.exe"
      StrCpy $R2 "$PROGRAMFILES64\Google\Chrome\Application\chrome.exe"
    ${EndIf}
  ${EndIf}
  ${If} $R2 == ""
    ${If} ${FileExists} "$PROGRAMFILES\Google\Chrome\Application\chrome.exe"
      StrCpy $R2 "$PROGRAMFILES\Google\Chrome\Application\chrome.exe"
    ${EndIf}
  ${EndIf}
  ${If} $R2 == ""
    ${If} ${FileExists} "$LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
      StrCpy $R2 "$LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    ${EndIf}
  ${EndIf}
  ${If} $R2 == ""
    !insertmacro SkynetAbortInstall "Google Chrome was not found; CDP could not be provisioned."
  ${EndIf}

  # ELECTRON_RUN_AS_NODE lets the already-installed Electron binary execute the
  # reviewed connector without bundling a second Node runtime.
  System::Call 'Kernel32::SetEnvironmentVariable(t "ELECTRON_RUN_AS_NODE", t "1")'

  # Explicit attach lane.  Port 0 avoids a predictable listener and Chrome
  # writes the ephemeral port plus WebSocket token to DevToolsActivePort.  The
  # connector cleans only prior Skynet-owned profiles on every launch.  Same-
  # user malware can still poll DevToolsActivePort; this residual risk is
  # deliberately reported by the capability gate and final status.
  nsExec::ExecToStack `"$INSTDIR\Skynet Desktop.exe" "${SKYNET_PIPE_CONNECTOR}" --cdp-attach-launch --chrome "$R2" --profile "${SKYNET_ATTACH_PROFILE}"`
  Pop $R3
  Pop $R4
  ${If} $R3 != 0
    # Chrome startup can lose a short race with its immediately preceding
    # teardown.  Retry once through the same contained launcher; it stops only
    # the exact Skynet-owned profile and recreates no user/default profile.
    Sleep 1000
    nsExec::ExecToStack `"$INSTDIR\Skynet Desktop.exe" "${SKYNET_PIPE_CONNECTOR}" --cdp-attach-launch --chrome "$R2" --profile "${SKYNET_ATTACH_PROFILE}"`
    Pop $R3
    Pop $R4
  ${EndIf}
  ${If} $R3 != 0
    System::Call 'Kernel32::SetEnvironmentVariable(t "ELECTRON_RUN_AS_NODE", t "")'
    !insertmacro SkynetAbortInstall "Chrome did not produce a Port-0 attach endpoint in the isolated Skynet profile."
  ${EndIf}

  # Launcher-owned lane.  The Node parent supplies inherited pipe handles 3/4,
  # sends Browser.getVersion, requires the response, and cleans its profile.
  # A bare --remote-debugging-pipe flag is not counted as support.
  nsExec::ExecToStack `"$INSTDIR\Skynet Desktop.exe" "${SKYNET_PIPE_CONNECTOR}" --cdp-pipe-smoke --chrome "$R2" --profile "${SKYNET_PIPE_ROOT}\InstallSmoke"`
  Pop $R3
  Pop $R4
  ${If} $R3 != 0
    Sleep 1000
    nsExec::ExecToStack `"$INSTDIR\Skynet Desktop.exe" "${SKYNET_PIPE_CONNECTOR}" --cdp-pipe-smoke --chrome "$R2" --profile "${SKYNET_PIPE_ROOT}\InstallSmoke"`
    Pop $R3
    Pop $R4
  ${EndIf}
  System::Call 'Kernel32::SetEnvironmentVariable(t "ELECTRON_RUN_AS_NODE", t "")'
  ${If} $R3 != 0
    !insertmacro SkynetAbortInstall "Chrome pipe transport did not return Browser.getVersion through inherited handles."
  ${EndIf}

  # A no-terminal supported relaunch route for the explicit attach lane.
  CreateShortCut "$SMPROGRAMS\Skynet Safe CDP Browser.lnk" "$SYSDIR\cmd.exe" '/d /c "set ELECTRON_RUN_AS_NODE=1&&$\"$INSTDIR\Skynet Desktop.exe$\" $\"${SKYNET_PIPE_CONNECTOR}$\" --cdp-attach-launch --chrome $\"$R2$\" --profile $\"${SKYNET_ATTACH_PROFILE}$\""'
!macroend

!macro SkynetStopOwnedChrome
  # Match the exact Skynet-owned profile roots anywhere in chrome.exe command
  # lines. Chrome quotes --user-data-dir for child processes, so requiring the
  # unquoted argument spelling leaves those owned children alive.
  nsExec::ExecToStack `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process | Where-Object { $$_.Name -eq 'chrome.exe' -and ($$_.CommandLine -like '*${SKYNET_ATTACH_ROOT}*' -or $$_.CommandLine -like '*${SKYNET_PIPE_ROOT}*') } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"`
  Pop $R0
  Pop $R1
!macroend

!macro customUnInstall
  !insertmacro SkynetStopOwnedChrome
  Sleep 1000
  # One bounded second pass handles children that outlive their browser root.
  !insertmacro SkynetStopOwnedChrome
  Sleep 500
  Delete "$SMPROGRAMS\Skynet Safe CDP Browser.lnk"
  RMDir /r "${SKYNET_ATTACH_ROOT}"
  RMDir /r "${SKYNET_PIPE_ROOT}"
  Sleep 500
  RMDir /r "${SKYNET_ATTACH_ROOT}"
  RMDir /r "${SKYNET_PIPE_ROOT}"
  RMDir "$LOCALAPPDATA\Skynet"
!macroend

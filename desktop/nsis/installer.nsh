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
!define SKYNET_CONNECTOR_SHA256 "238a17bc65b31a1c5e42ef8f6fecc6a042b2ab30b4ac6705fee023390a016860"
!define SKYNET_PIPE_CONNECTOR_SHA256 "765c15f25b62426bb84ccde4206609df41a63912f36add52ad262b4b6f7bec37"

!macro SkynetAbortInstall MESSAGE
  MessageBox MB_ICONSTOP|MB_OK "${MESSAGE}" /SD IDOK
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

  # Windows Search identity is intentionally distinct from the terminal CLI. The
  # exact "Skynet" Start Menu alias launches Electron, while maintenance launchers
  # live under Skynet Tools so they do not compete as top-level Search results.
  CreateShortCut "$SMPROGRAMS\Skynet.lnk" "$INSTDIR\Skynet Desktop.exe"
  CreateDirectory "$SMPROGRAMS\Skynet Tools"

  # A no-terminal supported relaunch route for the explicit attach lane.
  CreateShortCut "$SMPROGRAMS\Skynet Tools\Safe CDP Browser.lnk" "$SYSDIR\cmd.exe" '/d /c "set ELECTRON_RUN_AS_NODE=1&&$\"$INSTDIR\Skynet Desktop.exe$\" $\"${SKYNET_PIPE_CONNECTOR}$\" --cdp-attach-launch --chrome $\"$R2$\" --profile $\"${SKYNET_ATTACH_PROFILE}$\""'
!macroend

!macro SkynetStopOwnedChrome
  # Stop only chrome.exe processes whose command line names one of the two
  # installer-owned profile roots. A bounded convergence loop is required:
  # Chrome children can survive their browser root briefly after Stop-Process.
  # Reconstruct the roots from LOCALAPPDATA inside PowerShell so usernames
  # containing quote characters cannot corrupt the command.
  nsExec::ExecToStack `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$base=Join-Path $$env:LOCALAPPDATA 'Skynet'; $$attach=Join-Path $$base 'ChromeAttach'; $$pipe=Join-Path $$base 'ChromePipe'; $$deadline=(Get-Date).AddSeconds(15); do { $$owned=@(Get-CimInstance Win32_Process | Where-Object { $$_.Name -eq 'chrome.exe' -and ($$_.CommandLine -like ('*'+$$attach+'*') -or $$_.CommandLine -like ('*'+$$pipe+'*')) }); foreach($$process in $$owned){ Stop-Process -Id $$process.ProcessId -Force -ErrorAction SilentlyContinue }; if($$owned.Count -eq 0){ break }; Start-Sleep -Milliseconds 250 } while((Get-Date) -lt $$deadline); $$remaining=@(Get-CimInstance Win32_Process | Where-Object { $$_.Name -eq 'chrome.exe' -and ($$_.CommandLine -like ('*'+$$attach+'*') -or $$_.CommandLine -like ('*'+$$pipe+'*')) }); if($$remaining.Count -gt 0){ exit 2 }; exit 0"`
  Pop $R0
  Pop $R1
!macroend

!macro SkynetRemoveOwnedChromeRoots
  # File handles can remain briefly after the final owned Chrome process exits.
  # Retry removal of only the two Skynet-owned roots. Remove the Skynet parent
  # only when it is empty.
  # Windows can hold profile files beyond a single 15-second cleanup.
  # A failed removal must still check the second root. Report any persistent failure.
  Push $R9
  StrCpy $R9 0
  SkynetCleanupAttempt:
  IntOp $R9 $R9 + 1
  nsExec::ExecToStack `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$base=Join-Path $$env:LOCALAPPDATA 'Skynet'; $$roots=@((Join-Path $$base 'ChromeAttach'),(Join-Path $$base 'ChromePipe')); $$failed=0; foreach($$root in $$roots){ $$deadline=(Get-Date).AddSeconds(15); do { if(-not (Test-Path -LiteralPath $$root)){ break }; Remove-Item -LiteralPath $$root -Recurse -Force -ErrorAction SilentlyContinue; if(-not (Test-Path -LiteralPath $$root)){ break }; Start-Sleep -Milliseconds 250 } while((Get-Date) -lt $$deadline); if(Test-Path -LiteralPath $$root){ $$failed=1 } }; if($$failed){ exit 2 }; if((Test-Path -LiteralPath $$base) -and @(Get-ChildItem -LiteralPath $$base -Force -ErrorAction SilentlyContinue).Count -eq 0){ Remove-Item -LiteralPath $$base -Force -ErrorAction SilentlyContinue }; exit 0"`
  Pop $R0
  Pop $R1
  StrCmp $R0 "0" SkynetCleanupDone
  IntCmp $R9 3 SkynetCleanupFailed SkynetCleanupRetry SkynetCleanupFailed
  SkynetCleanupRetry:
    Sleep 1000
    Goto SkynetCleanupAttempt
  SkynetCleanupFailed:
    SetErrorLevel 2
  SkynetCleanupDone:
  Pop $R9
!macroend

!macro customUnInstall
  !insertmacro SkynetStopOwnedChrome
  Delete "$SMPROGRAMS\Skynet.lnk"
  Delete "$SMPROGRAMS\Skynet Tools\Safe CDP Browser.lnk"
  RMDir "$SMPROGRAMS\Skynet Tools"
  !insertmacro SkynetRemoveOwnedChromeRoots
!macroend


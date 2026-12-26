from pathlib import Path


def _repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "desktop" / "nsis" / "installer.nsh").is_file():
            return parent
    raise RuntimeError("repository root with desktop/nsis/installer.nsh was not found")


INSTALLER_INCLUDE = _repo_root() / "desktop" / "nsis" / "installer.nsh"


def _macro(source: str, name: str) -> str:
    start = source.index(f"!macro {name}")
    end = source.index("!macroend", start)
    return source[start:end]


def test_uninstaller_waits_for_only_owned_chrome_profiles():
    source = INSTALLER_INCLUDE.read_text(encoding="utf-8")
    stop_macro = _macro(source, "SkynetStopOwnedChrome")
    uninstall_macro = _macro(source, "customUnInstall")

    assert "$$_.Name -eq 'chrome.exe'" in stop_macro
    assert "Join-Path $$base 'ChromeAttach'" in stop_macro
    assert "Join-Path $$base 'ChromePipe'" in stop_macro
    assert "Stop-Process -Id $$process.ProcessId -Force" in stop_macro
    assert "AddSeconds(15)" in stop_macro
    assert "Start-Sleep -Milliseconds 250" in stop_macro
    assert "$$remaining.Count -gt 0" in stop_macro
    assert "Stop-Process -Name chrome" not in stop_macro
    assert "$LOCALAPPDATA\\Google\\Chrome" not in stop_macro
    assert uninstall_macro.count("!insertmacro SkynetStopOwnedChrome") == 1


def test_uninstaller_retries_deleting_only_declared_skynet_capability_roots():
    source = INSTALLER_INCLUDE.read_text(encoding="utf-8")
    remove_macro = _macro(source, "SkynetRemoveOwnedChromeRoots")
    uninstall_macro = _macro(source, "customUnInstall")

    assert "Join-Path $$base 'ChromeAttach'" in remove_macro
    assert "Join-Path $$base 'ChromePipe'" in remove_macro
    assert "Remove-Item -LiteralPath $$root -Recurse -Force" in remove_macro
    assert "AddSeconds(15)" in remove_macro
    assert "Start-Sleep -Milliseconds 250" in remove_macro
    assert "Get-ChildItem -LiteralPath $$base" in remove_macro
    assert "$LOCALAPPDATA\\Google\\Chrome" not in remove_macro
    assert uninstall_macro.count("!insertmacro SkynetRemoveOwnedChromeRoots") == 1

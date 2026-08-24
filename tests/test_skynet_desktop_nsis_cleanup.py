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


def test_uninstaller_matches_exact_owned_profile_roots_independent_of_argument_quoting():
    source = INSTALLER_INCLUDE.read_text(encoding="utf-8")
    stop_macro = _macro(source, "SkynetStopOwnedChrome")
    uninstall_macro = _macro(source, "customUnInstall")

    assert "$$_.Name -eq 'chrome.exe'" in stop_macro
    assert "'*${SKYNET_ATTACH_ROOT}*'" in stop_macro
    assert "'*${SKYNET_PIPE_ROOT}*'" in stop_macro
    assert "--user-data-dir=${SKYNET_ATTACH_ROOT}" not in stop_macro
    assert "--user-data-dir=${SKYNET_PIPE_ROOT}" not in stop_macro
    assert "Stop-Process -Id $$_.ProcessId -Force" in stop_macro
    assert uninstall_macro.count("!insertmacro SkynetStopOwnedChrome") == 2


def test_uninstaller_deletes_only_declared_skynet_capability_roots():
    source = INSTALLER_INCLUDE.read_text(encoding="utf-8")
    uninstall_macro = _macro(source, "customUnInstall")

    assert 'RMDir /r "${SKYNET_ATTACH_ROOT}"' in uninstall_macro
    assert 'RMDir /r "${SKYNET_PIPE_ROOT}"' in uninstall_macro
    assert 'RMDir "$LOCALAPPDATA\\Skynet"' in uninstall_macro
    assert "$LOCALAPPDATA\\Google\\Chrome" not in uninstall_macro

#!/usr/bin/env python3
"""Fail-closed proof for the capabilities provisioned by Skynet Desktop.

The installer must prove effects, not package names: a real image decode, a
real DevTools endpoint, the exact reviewed stdlib connector, and a launcher
whose user-data-dir cannot expose the owner's default-profile cookies.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys

PRESENT = "present"
ABSENT = "absent"
UNKNOWN = "unknown"

DEFAULT_CDP_PORTS = (9226, 9222, 9333)
PILLOW_VERSION = "12.3.0"
CONNECTOR_SHA256 = "238a17bc65b31a1c5e42ef8f6fecc6a042b2ab30b4ac6705fee023390a016860"
PIPE_CONNECTOR_SHA256 = "765c15f25b62426bb84ccde4206609df41a63912f36add52ad262b4b6f7bec37"
INSTALL_REQUIRED = (
    "vision",
    "cdp_attach",
    "cdp_pipe",
    "cdp_connector",
    "cdp_pipe_connector",
)
CLIS = ("codex", "claude", "agy")


def default_capability_root() -> Path:
    override = os.environ.get("SKYNET_CAPABILITY_ROOT")
    if override:
        return Path(override)
    application = discover_application()
    if application:
        return application.parent / "resources" / "capabilities"
    local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    return local / "Programs" / "Skynet Desktop" / "resources" / "capabilities"


def discover_application() -> Path | None:
    if sys.platform == "win32":
        try:
            import winreg

            base = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as uninstall:
                for index in range(winreg.QueryInfoKey(uninstall)[0]):
                    with winreg.OpenKey(uninstall, winreg.EnumKey(uninstall, index)) as entry:
                        try:
                            name = str(winreg.QueryValueEx(entry, "DisplayName")[0])
                            location = str(winreg.QueryValueEx(entry, "InstallLocation")[0])
                        except OSError:
                            continue
                        candidate = Path(location) / "Skynet Desktop.exe"
                        if name.startswith("Skynet Desktop") and candidate.is_file():
                            return candidate
        except OSError:
            pass
    local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    candidate = local / "Programs" / "Skynet Desktop" / "Skynet Desktop.exe"
    return candidate if candidate.is_file() else None


def discover_chrome() -> Path | None:
    candidates = []
    for variable in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        if os.environ.get(variable):
            candidates.append(
                Path(os.environ[variable]) / "Google" / "Chrome" / "Application" / "chrome.exe"
            )
    return next((path for path in candidates if path.is_file()), None)


def _probe_port(port: int, timeout: float = 1.5):
    """Return True (accepted), False (refused), or None (could not tell)."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except (socket.timeout, TimeoutError):
        return None
    except ConnectionRefusedError:
        return False
    except OSError as exc:
        return False if getattr(exc, "errno", None) in (61, 111, 10061) else None


def _is_cdp_endpoint(port: int, timeout: float = 1.5):
    """Confirm DevTools protocol; an unrelated open socket is not CDP."""
    from urllib.error import HTTPError, URLError
    from urllib.request import urlopen

    try:
        with urlopen(f"http://127.0.0.1:{port}/json/version", timeout=timeout) as response:
            body = response.read(4096).decode("utf-8", "replace")
        return "webSocketDebuggerUrl" in body or "Protocol-Version" in body
    except HTTPError:
        return False
    except (URLError, OSError, ValueError):
        return None


def _which(name: str):
    return shutil.which(name)


def detect_cdp(ports=DEFAULT_CDP_PORTS) -> dict:
    chrome = (
        _which("chrome")
        or _which("google-chrome")
        or _which("chrome.exe")
        or _which("msedge")
    )
    indeterminate = False
    for port in ports:
        reached = _probe_port(port)
        if reached is None:
            indeterminate = True
            continue
        if reached:
            spoke_cdp = _is_cdp_endpoint(port)
            if spoke_cdp is True:
                return {
                    "capability": "cdp",
                    "state": PRESENT,
                    "evidence": f"127.0.0.1:{port} answered /json/version as a DevTools endpoint",
                    "detail": {"live_ports": [port], "browser_binary": chrome},
                }
            if spoke_cdp is None:
                indeterminate = True
    if indeterminate:
        return {
            "capability": "cdp",
            "state": UNKNOWN,
            "evidence": "a candidate port neither refused nor identified itself as DevTools in time",
            "detail": {"live_ports": [], "browser_binary": chrome},
        }
    if not chrome:
        return {
            "capability": "cdp",
            "state": ABSENT,
            "evidence": "no chrome/edge binary on PATH, and every candidate port refused",
            "detail": {"live_ports": [], "browser_binary": None},
        }
    return {
        "capability": "cdp",
        "state": UNKNOWN,
        "evidence": (
            f"browser present at {chrome} but no debug port among {list(ports)}; "
            "Chrome 136+ requires a non-default --user-data-dir"
        ),
        "detail": {"live_ports": [], "browser_binary": chrome},
    }


def detect_vision(python_exe: str | None = None) -> dict:
    exe = python_exe or sys.executable
    code = (
        "import PIL,PIL.Image,io,base64;"
        "b=base64.b64decode("
        "'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==');"
        "im=PIL.Image.open(io.BytesIO(b));im.load();print(PIL.__version__,im.size[0],im.size[1])"
    )
    try:
        result = subprocess.run(
            [exe, "-c", code], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "capability": "vision",
            "state": UNKNOWN,
            "evidence": f"could not run python to test decode: {exc}",
            "detail": {},
        }
    output = (result.stdout or "").strip()
    if result.returncode == 0 and output == f"{PILLOW_VERSION} 1 1":
        return {
            "capability": "vision",
            "state": PRESENT,
            "evidence": f"decoded a 1x1 PNG in-process: '{output}'",
            "detail": {"pillow": output.split()[0], "python": exe},
        }
    if result.returncode == 0 and output.endswith(" 1 1"):
        return {
            "capability": "vision",
            "state": ABSENT,
            "evidence": (
                f"decoded pixels but Pillow version is {output.split()[0]}, "
                f"not pinned {PILLOW_VERSION}"
            ),
            "detail": {"pillow": output.split()[0], "python": exe},
        }
    if "ModuleNotFoundError" in (result.stderr or ""):
        return {
            "capability": "vision",
            "state": ABSENT,
            "evidence": "Pillow not importable (ModuleNotFoundError)",
            "detail": {"python": exe},
        }
    return {
        "capability": "vision",
        "state": UNKNOWN,
        "evidence": (
            f"decode probe failed rc={result.returncode}: "
            f"{((result.stderr or result.stdout) or '').strip()[:120]}"
        ),
        "detail": {"python": exe},
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def detect_cdp_connector(capability_root: Path | None = None) -> dict:
    path = (capability_root or default_capability_root()) / "chrome_cdp.py"
    if not path.is_file():
        return {
            "capability": "cdp_connector",
            "state": ABSENT,
            "evidence": f"reviewed connector is missing: {path}",
            "detail": {"path": str(path), "expected_sha256": CONNECTOR_SHA256},
        }
    try:
        actual = _sha256(path)
    except OSError as exc:
        return {
            "capability": "cdp_connector",
            "state": UNKNOWN,
            "evidence": f"could not hash connector: {exc}",
            "detail": {"path": str(path), "expected_sha256": CONNECTOR_SHA256},
        }
    state = PRESENT if actual == CONNECTOR_SHA256 else ABSENT
    evidence = (
        f"connector exact SHA-256 matched at {path}"
        if state == PRESENT
        else f"connector SHA-256 mismatch at {path}"
    )
    return {
        "capability": "cdp_connector",
        "state": state,
        "evidence": evidence,
        "detail": {
            "path": str(path),
            "sha256": actual,
            "expected_sha256": CONNECTOR_SHA256,
        },
    }


def detect_cdp_pipe_connector(capability_root: Path | None = None) -> dict:
    path = (capability_root or default_capability_root()) / "chrome_cdp_pipe.cjs"
    if not path.is_file():
        return {
            "capability": "cdp_pipe_connector",
            "state": ABSENT,
            "evidence": f"pipe connector is missing: {path}",
            "detail": {"path": str(path), "expected_sha256": PIPE_CONNECTOR_SHA256},
        }
    try:
        actual = _sha256(path)
    except OSError as exc:
        return {
            "capability": "cdp_pipe_connector",
            "state": UNKNOWN,
            "evidence": f"could not hash pipe connector: {exc}",
            "detail": {"path": str(path), "expected_sha256": PIPE_CONNECTOR_SHA256},
        }
    return {
        "capability": "cdp_pipe_connector",
        "state": PRESENT if actual == PIPE_CONNECTOR_SHA256 else ABSENT,
        "evidence": (
            f"pipe connector exact SHA-256 matched at {path}"
            if actual == PIPE_CONNECTOR_SHA256
            else f"pipe connector SHA-256 mismatch at {path}"
        ),
        "detail": {
            "path": str(path),
            "sha256": actual,
            "expected_sha256": PIPE_CONNECTOR_SHA256,
        },
    }


def _contained(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve()
        expected = root.resolve()
        return resolved == expected or expected in resolved.parents
    except OSError:
        return False


def detect_cdp_attach(capability_root: Path | None = None) -> dict:
    root = capability_root or default_capability_root()
    local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    expected_root = local / "Skynet" / "ChromeAttach"
    profile = expected_root / "Active"
    active_port_file = profile / "DevToolsActivePort"
    detail = {
        "profile": str(profile),
        "active_port_file": str(active_port_file),
        "same_user_risk": (
            "another process running as the same OS user can poll DevToolsActivePort and hijack the session"
        ),
    }
    if not _contained(profile, expected_root):
        return {
            "capability": "cdp_attach",
            "state": ABSENT,
            "evidence": "provisioning receipt points outside the isolated Skynet ChromeAttach root",
            "detail": detail,
        }
    try:
        lines = active_port_file.read_text(encoding="utf-8").splitlines()
        port = int(lines[0])
        token_present = len(lines) >= 2 and lines[1].startswith("/devtools/browser/")
    except (OSError, UnicodeError, ValueError, IndexError):
        return {
            "capability": "cdp_attach",
            "state": ABSENT,
            "evidence": f"isolated profile has no valid DevToolsActivePort: {active_port_file}",
            "detail": detail,
        }
    detail.update({"port": port, "websocket_token_present": token_present})
    spoke = _is_cdp_endpoint(port)
    if spoke is True and token_present:
        return {
            "capability": "cdp_attach",
            "state": PRESENT,
            "evidence": (
                f"Port-0 attach lane produced live DevTools port {port} in the isolated Skynet profile"
            ),
            "detail": detail,
        }
    return {
        "capability": "cdp_attach",
        "state": UNKNOWN if spoke is None else ABSENT,
        "evidence": "DevToolsActivePort exists but the endpoint/token proof is incomplete",
        "detail": detail,
    }


def detect_cdp_pipe(
    capability_root: Path | None = None,
    application: Path | None = None,
    chrome: Path | None = None,
) -> dict:
    root = capability_root or default_capability_root()
    app = application or discover_application()
    browser = chrome or discover_chrome()
    connector = root / "chrome_cdp_pipe.cjs"
    local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    pipe_root = local / "Skynet" / "ChromePipe"
    profile = pipe_root / "GateSmoke"
    detail = {
        "application": str(app) if app else None,
        "chrome": str(browser) if browser else None,
        "connector": str(connector),
        "profile": str(profile),
    }
    if not app or not app.is_file() or not browser or not browser.is_file() or not connector.is_file():
        return {
            "capability": "cdp_pipe",
            "state": ABSENT,
            "evidence": "pipe smoke prerequisites are missing",
            "detail": detail,
        }
    env = os.environ.copy()
    env["ELECTRON_RUN_AS_NODE"] = "1"
    try:
        result = subprocess.run(
            [
                str(app), str(connector), "--cdp-pipe-smoke",
                "--chrome", str(browser), "--profile", str(profile),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "capability": "cdp_pipe",
            "state": UNKNOWN,
            "evidence": f"pipe Browser.getVersion smoke could not run: {exc}",
            "detail": detail,
        }
    messages = []
    for line in (result.stdout or "").splitlines():
        try:
            messages.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    proof = next(
        (
            row for row in messages
            if isinstance(row, dict)
            and row.get("ok") is True
            and row.get("transport") == "pipe"
            and row.get("product")
        ),
        None,
    )
    cleaned = not profile.exists()
    detail.update({
        "returncode": result.returncode,
        "profile_cleaned": cleaned,
        "product": proof.get("product") if proof else None,
        "protocol_version": proof.get("protocolVersion") if proof else None,
    })
    if result.returncode == 0 and proof and cleaned:
        return {
            "capability": "cdp_pipe",
            "state": PRESENT,
            "evidence": "launcher-owned Chrome returned Browser.getVersion over inherited pipe handles",
            "detail": detail,
        }
    return {
        "capability": "cdp_pipe",
        "state": ABSENT,
        "evidence": "pipe smoke did not return a valid response and clean its owned profile",
        "detail": detail,
    }


def detect_cli(name: str) -> dict:
    path = _which(name)
    if path:
        return {
            "capability": f"cli:{name}",
            "state": PRESENT,
            "evidence": f"resolved on PATH: {path}",
            "detail": {"path": path},
        }
    return {
        "capability": f"cli:{name}",
        "state": ABSENT,
        "evidence": f"'{name}' not found on PATH",
        "detail": {"path": None},
    }


def summarize(caps, required=None) -> dict:
    rows = list(caps)
    by = {PRESENT: [], ABSENT: [], UNKNOWN: []}
    states = {}
    for capability in rows:
        by[capability["state"]].append(capability["capability"])
        states[capability["capability"]] = capability["state"]
    required_names = list(required) if required is not None else list(states)
    required_absent = [name for name in required_names if states.get(name) == ABSENT]
    required_unknown = [name for name in required_names if states.get(name) != PRESENT and name not in required_absent]
    return {
        "present": by[PRESENT],
        "absent": by[ABSENT],
        "unknown": by[UNKNOWN],
        "required": required_names,
        "required_absent": required_absent,
        "required_unknown": required_unknown,
        "ready": not required_absent and not required_unknown,
        "needs_action": required_absent + required_unknown,
    }


def detect_all(
    python_exe: str | None = None,
    ports=DEFAULT_CDP_PORTS,
    capability_root: Path | None = None,
    application: Path | None = None,
    chrome: Path | None = None,
) -> dict:
    root = capability_root or default_capability_root()
    caps = [
        detect_cdp(ports),
        detect_vision(python_exe),
        detect_cdp_attach(root),
        detect_cdp_pipe(root, application, chrome),
        detect_cdp_connector(root),
        detect_cdp_pipe_connector(root),
    ]
    caps += [detect_cli(name) for name in CLIS]
    return {
        "schema": "skynet.installer_capabilities/2",
        "host": {
            "platform": sys.platform,
            "python": sys.version.split()[0],
            "node": (
                os.environ.get("COMPUTERNAME")
                or (os.uname().nodename if hasattr(os, "uname") else None)
            ),
        },
        "capability_root": str(root),
        "capabilities": caps,
        "summary": summarize(caps, INSTALL_REQUIRED),
    }


def render(report) -> str:
    output = ["SKYNET INSTALLER CAPABILITIES", "=" * 58]
    for capability in report["capabilities"]:
        mark = {PRESENT: "OK  ", ABSENT: "MISS", UNKNOWN: "????"}[capability["state"]]
        output.append(
            f"{mark}  {capability['capability']:<14} {capability['evidence'][:70]}"
        )
    summary = report["summary"]
    output.append("-" * 58)
    output.append(
        f"ready={summary['ready']} required={','.join(summary['required'])} "
        f"absent={len(summary['required_absent'])} unknown={len(summary['required_unknown'])}"
    )
    if summary["required_unknown"]:
        output.append("note: 'unknown' is not 'absent' -- re-probe before provisioning")
    return "\n".join(output)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify Skynet installer capabilities")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--gate", action="store_true", help="exit 2 unless install-required effects are PRESENT")
    parser.add_argument("--python", default=None)
    parser.add_argument("--capability-root", type=Path, default=None)
    parser.add_argument("--application", type=Path, default=None)
    parser.add_argument("--chrome", type=Path, default=None)
    args = parser.parse_args(argv)

    report = detect_all(
        args.python,
        capability_root=args.capability_root,
        application=args.application,
        chrome=args.chrome,
    )
    print(json.dumps(report, indent=2) if args.json else render(report))
    if args.gate and not report["summary"]["ready"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

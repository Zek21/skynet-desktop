#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.skynet_atomic import interprocess_file_lock
from tools.skynet_desktop_release_gate import NSIS_INSTALL_TIMEOUT_S

DESKTOP = ROOT / "desktop"
POLICY = ROOT / "data" / "skynet_desktop_release_verification_policy.json"
RAW_GATE = ROOT / "tools" / "skynet_desktop_release_gate.py"
PREFLIGHT = DESKTOP / "scripts" / "unsigned_release_preflight.mjs"
DEFAULT_RECEIPT = ROOT / "data" / "runs" / "AR-20260922-SKYNET-DESKTOP-UNSIGNED-RELEASE" / "triple_verification_latest.json"
VERIFICATION_LOCK_TARGET = ROOT / "data" / "locks" / "skynet_desktop_release_verification.json"
VERIFICATION_LOCK_TIMEOUT_S = 600.0
SCHEMA = "skynet.desktop.release_triple_verification/1"
IDENTITY_KEYS = (
    "installer_sha256", "installer_bytes", "embedded_application_sha256",
    "embedded_app_asar_sha256", "source_digest", "wrapper_config_digest",
)

# A parent timing out during uninstallation can orphan Windows shell state.
# Allow both uninstalls (ordinary and recovery), Search convergence, then
# payload, UI, capabilities and cleanup checks on a busy machine.
PASS_TIMEOUT_S = NSIS_INSTALL_TIMEOUT_S + 240 + 240 + 180 + 360


def verification_timeout(passes: int) -> float:
    # Preflight and independent PowerShell readback each have a 60s bound.
    return VERIFICATION_LOCK_TIMEOUT_S + passes * (60 + PASS_TIMEOUT_S + 60) + 60


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise RuntimeError(f"{path} must contain one JSON object")
    return value

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_stdout(stdout: str, label: str) -> dict[str, Any]:
    text = stdout.strip()
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start < 0 or end <= start:
            raise RuntimeError(f"{label} produced no JSON")
        value = json.loads(text[start:end + 1])
    if not isinstance(value, dict):
        raise RuntimeError(f"{label} output was not an object")
    return value

def run_json(command: list[str], cwd: Path, timeout: int, label: str, env: dict[str, str] | None = None) -> dict[str, Any]:
    proc = subprocess.run(
        command, cwd=cwd, capture_output=True, text=True, timeout=timeout,
        check=False, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode:
        tail = (proc.stderr or proc.stdout or "")[-1000:].replace("\r", " ").replace("\n", " ")
        raise RuntimeError(f"{label} failed rc={proc.returncode}: {tail}")
    return parse_stdout(proc.stdout, label)

def installer_path() -> Path:
    version = str(read_json(DESKTOP / "package.json").get("version") or "").strip()
    path = DESKTOP / "dist" / f"Skynet-Desktop-Setup-{version}-x64.exe"
    if not version or not path.is_file():
        raise RuntimeError(f"canonical installer missing: {path}")
    return path.resolve()

def artifact_row(report: dict[str, Any], installer: Path) -> dict[str, Any]:
    for row in report.get("artifacts") or []:
        if isinstance(row, dict):
            try:
                if Path(str(row.get("path") or "")).resolve() == installer:
                    return row
            except Exception:
                pass
    raise RuntimeError("release gate omitted canonical installer artifact")

def powershell_readback(installer: Path) -> dict[str, Any]:
    exe = shutil.which("powershell") or shutil.which("powershell.exe")
    if not exe:
        raise RuntimeError("powershell_not_found")
    quoted = str(installer).replace("'", "''")
    source = rf"""
$ErrorActionPreference='Stop'
$installer='{quoted}'
$sig=Get-AuthenticodeSignature -LiteralPath $installer
$cli=Get-Command skynet -ErrorAction Stop
$links=@(
 "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Skynet.lnk",
 "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Skynet Desktop.lnk",
 "$env:USERPROFILE\Desktop\Skynet Desktop.lnk"
)|Where-Object{{Test-Path -LiteralPath $_}}
$uninstall=@(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue|ForEach-Object{{try{{Get-ItemProperty $_.PSPath -ErrorAction Stop}}catch{{}}}}|Where-Object{{$_.DisplayName -like 'Skynet Desktop*'}})
$apps=@(Get-StartApps -ErrorAction SilentlyContinue|Where-Object{{$_.Name -eq 'Skynet Desktop'}})
$temps=@(Get-ChildItem $env:TEMP -Directory -Filter 'skynet-desktop-install-audit-*' -ErrorAction SilentlyContinue)
$active=@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue|Where-Object{{($_.ExecutablePath -and $_.ExecutablePath -like '*skynet-desktop-install-audit-*') -or ($_.CommandLine -and $_.CommandLine -like '*skynet-desktop-install-audit-*')}}|Where-Object{{$_.ProcessId -ne $PID}})
[pscustomobject]@{{
 installer_sha256=(Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLower()
 installer_bytes=(Get-Item -LiteralPath $installer).Length
 authenticode_status=[string]$sig.Status
 signer=if($sig.SignerCertificate){{$sig.SignerCertificate.Subject}}else{{$null}}
 cli_path=$cli.Path
 shortcuts=@($links)
 uninstall_entries=$uninstall.Count
 start_apps=$apps.Count
 active_audit_processes=$active.Count
 installed_application_residue=@($temps|Where-Object{{Test-Path -LiteralPath (Join-Path $_.FullName 'installed\Skynet Desktop.exe')}}|ForEach-Object{{$_.FullName}})
}}|ConvertTo-Json -Depth 4 -Compress
"""
    deadline = time.monotonic() + 15.0
    while True:
        proc = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", source],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode:
            raise RuntimeError(f"powershell_readback_failed:{proc.returncode}:{proc.stderr[-800:]}")
        result = parse_stdout(proc.stdout, "powershell_readback")
        clean = (
            result.get("shortcuts") in ([], None)
            and int(result.get("uninstall_entries") or 0) == 0
            and int(result.get("start_apps") or 0) == 0
            and int(result.get("active_audit_processes") or 0) == 0
            and result.get("installed_application_residue") in ([], None)
        )
        if clean or time.monotonic() >= deadline:
            return result
        time.sleep(0.5)

def require_ok(value: Any, issues: list[str], name: str) -> None:
    if not isinstance(value, dict) or value.get("ok") is not True:
        issues.append(f"{name}_not_ok")

def validate_pass(preflight: dict[str, Any], report: dict[str, Any], readback: dict[str, Any], installer: Path):
    issues: list[str] = []
    if preflight.get("ok") is not True or preflight.get("distributionMode") != "unsigned":
        issues.append("unsigned_preflight_failed")
    if report.get("ok") is not True or report.get("distribution_mode") != "unsigned":
        issues.append("release_gate_failed")
    if report.get("errors") not in ([], None):
        issues.append("release_gate_has_errors")
    artifact = artifact_row(report, installer)
    signature = artifact.get("signature") if isinstance(artifact.get("signature"), dict) else {}
    if artifact.get("ok") is not True:
        issues.append("installer_artifact_not_ok")
    if signature.get("status") != "NotSigned" or str(signature.get("signer_subject") or ""):
        issues.append("installer_artifact_signature_invalid")

    nsis = report.get("nsis_install_audit") if isinstance(report.get("nsis_install_audit"), dict) else {}
    for value, name in (
        (nsis.get("install_shell"), "install_shell"),
        (nsis.get("installed_tree"), "installed_tree"),
        (nsis.get("uninstall_verification"), "uninstall_verification"),
        (report.get("ui_launch_audit"), "ui_launch_audit"),
        (report.get("windows_search_identity_audit"), "windows_search_identity_audit"),
        (report.get("installer_capabilities_audit"), "installer_capabilities_audit"),
        (report.get("installer_capability_cleanup_audit"), "installer_capability_cleanup_audit"),
    ):
        require_ok(value, issues, name)

    actual_installer_sha256 = sha256(installer)
    actual_installer_bytes = installer.stat().st_size
    if str(artifact.get("sha256") or "").lower() != actual_installer_sha256:
        issues.append("installer_artifact_hash_mismatch")
    if artifact.get("bytes") != actual_installer_bytes:
        issues.append("installer_artifact_bytes_mismatch")
    if str(readback.get("installer_sha256") or "").lower() != actual_installer_sha256:
        issues.append("independent_installer_hash_mismatch")
    if readback.get("installer_bytes") != actual_installer_bytes:
        issues.append("independent_installer_bytes_mismatch")
    if readback.get("authenticode_status") != "NotSigned" or readback.get("signer") not in (None, ""):
        issues.append("independent_authenticode_invalid")
    cli = str(readback.get("cli_path") or "")
    cli_norm = cli.replace("/", "\\").casefold()
    if not cli or "skynet desktop" in cli_norm or "\\desktop\\" in cli_norm:
        issues.append("terminal_skynet_cli_redirected_or_missing")
    if readback.get("shortcuts") not in ([], None):
        issues.append("post_pass_shortcut_residue")
    if int(readback.get("uninstall_entries") or 0):
        issues.append("post_pass_uninstall_registry_residue")
    if int(readback.get("start_apps") or 0):
        issues.append("post_pass_start_apps_residue")
    if int(readback.get("active_audit_processes") or 0):
        issues.append("post_pass_audit_process_residue")
    if readback.get("installed_application_residue") not in ([], None):
        issues.append("post_pass_installed_application_residue")

    wrapper = report.get("installer_wrapper_approval") if isinstance(report.get("installer_wrapper_approval"), dict) else {}
    payload = report.get("payload_binding") if isinstance(report.get("payload_binding"), dict) else {}
    summary = {
        "installer_sha256": str(artifact.get("sha256") or "").lower(),
        "installer_bytes": artifact.get("bytes"),
        "embedded_application_sha256": str(payload.get("embedded_application_sha256") or "").lower(),
        "embedded_app_asar_sha256": str(payload.get("embedded_app_asar_sha256") or "").lower(),
        "source_digest": str(wrapper.get("actual_source_digest") or "").lower(),
        "wrapper_config_digest": str(wrapper.get("actual_wrapper_config_digest") or "").lower(),
        "authenticode": signature.get("status"),
        "cli_path": cli,
        "ui_launch_ok": (report.get("ui_launch_audit") or {}).get("ok"),
        "windows_search_ok": (report.get("windows_search_identity_audit") or {}).get("ok"),
        "uninstall_ok": (nsis.get("uninstall_verification") or {}).get("ok"),
        "capabilities_ok": (report.get("installer_capabilities_audit") or {}).get("ok"),
    }
    return summary, sorted(set(issues))

def convergence_issues(rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return ["no_passes"]
    base = rows[0]
    return sorted({
        f"pass_{idx}_identity_drift:{key}"
        for idx, row in enumerate(rows[1:], start=2)
        for key in IDENTITY_KEYS
        if row.get(key) != base.get(key)
    })

def write_receipt(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

def _run_once(passes: int, receipt_path: Path) -> dict[str, Any]:
    policy = read_json(POLICY)
    minimum = int(policy.get("minimum_passes") or 0)
    if minimum < 3:
        raise RuntimeError("policy minimum_passes must be >= 3")
    if passes < minimum:
        raise RuntimeError(f"requested passes {passes} below minimum {minimum}")
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node_not_found")
    installer = installer_path()
    initial = {"sha256": sha256(installer), "bytes": installer.stat().st_size}
    rows: list[dict[str, Any]] = []
    issues: list[str] = []
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "ticket": "AR-20260922-SKYNET-DESKTOP-UNSIGNED-RELEASE",
        "host": platform.node(),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "policy_path": str(POLICY),
        "policy": policy,
        "requested_passes": passes,
        "minimum_passes": minimum,
        "installer": str(installer),
        "initial_installer_identity": initial,
        "passes": rows,
        "ok": False,
        "promotion_eligible": False,
        "issues": issues,
    }
    try:
        for pass_no in range(1, passes + 1):
            preflight = run_json([node, str(PREFLIGHT)], DESKTOP, 60, f"unsigned_preflight_pass_{pass_no}")
            inner_env = dict(os.environ)
            inner_env["SKYNET_DESKTOP_RELEASE_INNER_PASS"] = "1"
            report = run_json([sys.executable, str(RAW_GATE)], DESKTOP, PASS_TIMEOUT_S, f"release_gate_pass_{pass_no}", env=inner_env)
            readback = powershell_readback(installer)
            summary, pass_issues = validate_pass(preflight, report, readback, installer)
            rows.append({"pass": pass_no, "ok": not pass_issues, "issues": pass_issues, "summary": summary, "release_gate_schema": report.get("schema")})
            if pass_issues:
                issues.extend(f"pass_{pass_no}:{item}" for item in pass_issues)
                break
        if len(rows) == passes and all(row["ok"] for row in rows):
            issues.extend(convergence_issues([row["summary"] for row in rows]))
        if sha256(installer) != initial["sha256"] or installer.stat().st_size != initial["bytes"]:
            issues.append("installer_changed_during_verification")
    except Exception as exc:
        issues.append(f"exception:{type(exc).__name__}:{exc}")
    finally:
        issues[:] = sorted(set(issues))
        receipt["completed_at"] = datetime.now(timezone.utc).isoformat()
        receipt["completed_passes"] = len(rows)
        receipt["issues"] = issues
        receipt["ok"] = len(rows) == passes and passes >= minimum and all(row["ok"] for row in rows) and not issues
        receipt["promotion_eligible"] = receipt["ok"]
        write_receipt(receipt_path, receipt)
        archive = receipt_path.with_name(f"triple_verification_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json")
        if archive.resolve() != receipt_path.resolve():
            write_receipt(archive, receipt)
        receipt["receipt_path"] = str(receipt_path)
        receipt["receipt_sha256"] = sha256(receipt_path)
    return receipt

def run(passes: int, receipt_path: Path) -> dict[str, Any]:
    # Every empirical pass installs/uninstalls against the same per-user Windows
    # surfaces and the same contained ChromeAttach/ChromePipe roots. Concurrent
    # verifiers can therefore tear down each other's install-time smoke browser
    # and manufacture a false NSIS exit 2. Serialize the complete three-pass
    # transaction instead of weakening the installer or its cleanup checks.
    with interprocess_file_lock(
        VERIFICATION_LOCK_TARGET,
        timeout_s=VERIFICATION_LOCK_TIMEOUT_S,
    ):
        return _run_once(passes, receipt_path)

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--passes", type=int)
    parser.add_argument("--receipt", type=Path, default=DEFAULT_RECEIPT)
    args = parser.parse_args(argv)
    policy = read_json(POLICY)
    passes = args.passes if args.passes is not None else int(policy.get("default_passes") or 3)
    result = run(passes, args.receipt.resolve())
    print(json.dumps({
        "schema": result["schema"],
        "ok": result["ok"],
        "promotion_eligible": result["promotion_eligible"],
        "completed_passes": result["completed_passes"],
        "required_passes": result["requested_passes"],
        "installer": result["installer"],
        "installer_sha256": result["initial_installer_identity"]["sha256"],
        "issues": result["issues"],
        "receipt_path": result["receipt_path"],
        "receipt_sha256": result["receipt_sha256"],
    }, indent=2))
    return 0 if result["ok"] else 2

if __name__ == "__main__":
    raise SystemExit(main())

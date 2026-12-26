"""Build the Skynet Desktop installer WITH a build identity baked in.

`electron-builder --win` on its own produces an artifact whose only identity is the version
string, which is how two different payloads both came to be called 0.1.1 (app.asar c13382ec vs
6bf1ba06). This driver stamps every build first, so:

  * the packaged app.asar's package.json carries buildId + sourceDigest + sourceCommit,
  * the installer FILENAME carries the build id, so two payloads cannot share a name on disk,
  * an attestation lands next to the artifact recording exactly what was produced.

The attestation is what lets release approval move upstream: it binds reviewable source (a
commit and a content digest) to the mechanically-derived installer hash, instead of asking a
human to eyeball a 99.7MB NSIS wrapper.

Usage (from desktop/, via `npm run build:installer`):
    python ../tools/skynet_desktop_build.py [--dir] [--skip-build]
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent.parent
DESKTOP_ROOT = ROOT / "desktop"
DIST_ROOT = DESKTOP_ROOT / "dist"

sys.path.insert(0, str(ROOT))

from tools import skynet_desktop_build_stamp as build_stamp  # noqa: E402


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _electron_builder_command() -> list[str]:
    """Prefer the pinned local binary; fall back to npx rather than a global of unknown version.

    The release policy pins electronBuilderVersion, so silently building with whatever
    electron-builder happens to be on PATH would defeat the point of pinning it.
    """
    local = DESKTOP_ROOT / "node_modules" / ".bin"
    for candidate in ("electron-builder.cmd", "electron-builder"):
        binary = local / candidate
        if binary.is_file():
            return [str(binary)]
    npx = shutil.which("npx.cmd") or shutil.which("npx")
    if npx:
        return [npx, "--no-install", "electron-builder"]
    raise RuntimeError("electron-builder is not installed in desktop/node_modules")


def _azure_sign_config_from_env() -> dict[str, str]:
    """Read only non-secret Azure Trusted Signing resource metadata from the environment.

    Authentication remains in Azure Identity's AZURE_* variables and is never copied into
    package metadata, CLI arguments, build stamps, or logs.
    """
    mapping = {
        "endpoint": "SKYNET_AZURE_SIGN_ENDPOINT",
        "certificateProfileName": "SKYNET_AZURE_SIGN_PROFILE",
        "codeSigningAccountName": "SKYNET_AZURE_SIGN_ACCOUNT",
        "publisherName": "SKYNET_AZURE_SIGN_PUBLISHER",
    }
    result: dict[str, str] = {}
    for field, env_name in mapping.items():
        value = os.environ.get(env_name, "").strip()
        if value:
            result[field] = value
    return result


def _single_local_codesigning_cert_thumbprint() -> str | None:
    """Return the only usable local Windows code-signing cert thumbprint, if unambiguous.

    electron-builder does not auto-select a store certificate merely because exactly one exists;
    it requires certificateSha1 or certificateSubjectName.  The signed lane therefore resolves
    the same one-cert condition used by preflight into an explicit thumbprint for the builder.
    """
    if os.name != "nt":
        return None
    powershell = shutil.which("powershell.exe") or shutil.which("powershell")
    if not powershell:
        return None
    script = (
        "$now=Get-Date; "
        "$certs=@(@(Get-ChildItem Cert:\\CurrentUser\\My -CodeSigningCert -ErrorAction SilentlyContinue) + "
        "@(Get-ChildItem Cert:\\LocalMachine\\My -CodeSigningCert -ErrorAction SilentlyContinue) | "
        "Where-Object { $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now }); "
        "if($certs.Count -eq 1){$certs[0].Thumbprint}"
    )
    completed = subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
        cwd=str(DESKTOP_ROOT),
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        return None
    thumbprint = "".join((completed.stdout or "").split()).upper()
    if len(thumbprint) != 40 or any(ch not in "0123456789ABCDEF" for ch in thumbprint):
        return None
    return thumbprint


def _signtool_builder_args(package: dict[str, Any] | None) -> list[str]:
    if not package:
        return []
    build = package.get("build") if isinstance(package.get("build"), dict) else {}
    win = build.get("win") if isinstance(build.get("win"), dict) else {}
    signtool = win.get("signtoolOptions") if isinstance(win.get("signtoolOptions"), dict) else {}
    fields = ("certificateFile", "certificateSha1", "certificateSubjectName")
    return [f"-c.win.signtoolOptions.{field}={signtool[field]}" for field in fields if signtool.get(field)]


def _effective_package(package: dict[str, Any], signed: bool = False) -> dict[str, Any]:
    """Return the exact config electron-builder will receive without mutating package.json.

    Normal developer builds remain explicitly unsigned.  The signed release lane overlays
    only the three signing-policy switches and is allowed to proceed only after the dedicated
    identity preflight succeeds.
    """
    effective = copy.deepcopy(package)
    if not signed:
        return effective
    release = effective.setdefault("skynetRelease", {})
    build = effective.setdefault("build", {})
    win = build.setdefault("win", {})
    release["distributionMode"] = "signed"
    build["forceCodeSigning"] = True
    win["signExecutable"] = True
    azure_env = _azure_sign_config_from_env()
    if azure_env:
        azure = win.setdefault("azureSignOptions", {})
        for field, value in azure_env.items():
            azure.setdefault(field, value)

    signtool = win.get("signtoolOptions") if isinstance(win.get("signtoolOptions"), dict) else {}
    explicit_signtool = any(signtool.get(field) for field in ("certificateFile", "certificateSha1", "certificateSubjectName"))
    csc_link = bool((os.environ.get("WIN_CSC_LINK") or os.environ.get("CSC_LINK") or "").strip())
    azure_intent = bool(win.get("azureSignOptions"))
    if not explicit_signtool and not csc_link and not azure_intent:
        thumbprint = _single_local_codesigning_cert_thumbprint()
        if thumbprint:
            win.setdefault("signtoolOptions", {})["certificateSha1"] = thumbprint
    return effective


def _signed_preflight() -> int:
    node = shutil.which("node.exe") or shutil.which("node")
    if not node:
        print("SIGNED_RELEASE_BLOCKED: node is unavailable for signed preflight", file=sys.stderr)
        return 2
    completed = subprocess.run(
        [node, str(DESKTOP_ROOT / "scripts" / "signed_release_preflight.mjs"), "--signed"],
        cwd=str(DESKTOP_ROOT),
        check=False,
    )
    return completed.returncode


def _azure_sign_builder_args(package: dict[str, Any] | None) -> list[str]:
    if not package:
        return []
    build = package.get("build") if isinstance(package.get("build"), dict) else {}
    win = build.get("win") if isinstance(build.get("win"), dict) else {}
    azure = win.get("azureSignOptions") if isinstance(win.get("azureSignOptions"), dict) else {}
    fields = ("endpoint", "certificateProfileName", "codeSigningAccountName", "publisherName")
    return [f"-c.win.azureSignOptions.{field}={azure[field]}" for field in fields if azure.get(field)]


def run_build(
    stamp: dict[str, Any],
    dir_only: bool = False,
    signed: bool = False,
    effective_package: dict[str, Any] | None = None,
) -> int:
    command = [
        *_electron_builder_command(),
        "--win",
        *(["--dir"] if dir_only else []),
        *build_stamp.electron_builder_args(stamp),
        *(["-c.forceCodeSigning=true", "-c.win.signExecutable=true"] if signed else []),
        *(_signtool_builder_args(effective_package) if signed else []),
        *(_azure_sign_builder_args(effective_package) if signed else []),
    ]
    print("+ " + " ".join(command), flush=True)
    completed = subprocess.run(command, cwd=str(DESKTOP_ROOT), check=False)
    return completed.returncode


def write_attestation(stamp: dict[str, Any], *, installer_expected: bool = True) -> dict[str, Any]:
    """Record what the build ACTUALLY produced, not what it intended to produce.

    Hashes are read back off disk after the build. A missing artifact is recorded as null
    rather than omitted, so a consumer can tell "not built" from "not recorded".

    Reading back off disk is only truthful when THIS build was supposed to write that
    artifact. A `--dir` build produces no installer, so the installer path still holds
    whatever an earlier run left there. Observed 2026-09-18: a `--dir --signed` build
    reported installerSha256 fabda90a... , which was a two-day-old NotSigned installer
    from an unrelated unsigned run. That is how a stale unsigned artifact gets laundered
    into a signed build's receipt, so `installer_expected` gates the installer fields and
    `installerBuilt` states plainly whether this run produced one.
    """
    installer_name = build_stamp.installer_name(
        stamp["version"], stamp.get("distributionMode"), stamp["buildId"]
    )
    installer = DIST_ROOT / installer_name
    installer_built = bool(installer_expected and installer.is_file())
    unpacked = DIST_ROOT / "win-unpacked"
    attestation = dict(stamp)
    attestation.update({
        "installerName": installer_name if installer_expected else None,
        "installerSha256": _sha256(installer) if installer_built else None,
        "installerBytes": installer.stat().st_size if installer_built else None,
        "installerBuilt": installer_built,
        "appAsarSha256": _sha256(unpacked / "resources" / "app.asar"),
        "applicationSha256": _sha256(unpacked / "Skynet Desktop.exe"),
        "packageLockSha256": _sha256(DESKTOP_ROOT / "package-lock.json"),
    })
    build_stamp.ATTESTATION_PATH.write_text(
        json.dumps(attestation, indent=2) + "\n", encoding="utf-8"
    )
    return attestation


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the stamped Skynet Desktop installer")
    parser.add_argument("--dir", action="store_true", help="unpacked build only, no installer")
    parser.add_argument("--skip-build", action="store_true", help="re-stamp and re-attest without rebuilding")
    parser.add_argument("--signed", action="store_true", help="build through the fail-closed signed release lane")
    args = parser.parse_args(list(argv) if argv is not None else None)

    package = json.loads((DESKTOP_ROOT / "package.json").read_text(encoding="utf-8"))
    if args.signed:
        preflight = _signed_preflight()
        if preflight != 0:
            return preflight
    package = _effective_package(package, signed=args.signed)
    stamp = build_stamp.compute_stamp(package)
    print(f"build id: {stamp['buildId']}", flush=True)
    if not stamp["sourceMembersClean"]:
        # Not fatal -- local iteration is normal -- but never silent: the commit in this
        # attestation does not vouch for these bytes.
        print(
            "WARNING: reviewed source members are uncommitted; this build is identified by "
            f"content digest only ({', '.join(stamp['dirtyMembers']) or 'unknown members'})",
            file=sys.stderr,
            flush=True,
        )

    if not args.skip_build:
        code = run_build(
            stamp, dir_only=args.dir, signed=args.signed, effective_package=package
        )
        if code != 0:
            print(f"electron-builder failed ({code})", file=sys.stderr)
            return code

    attestation = write_attestation(stamp, installer_expected=not args.dir and not args.skip_build)
    print(json.dumps({
        "buildId": attestation["buildId"],
        "installerName": attestation["installerName"],
        "installerSha256": attestation["installerSha256"],
        "appAsarSha256": attestation["appAsarSha256"],
        "attestation": str(build_stamp.ATTESTATION_PATH),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Stage the dual-approval allowlist that binds ONE exact installer build.

`skynet_desktop_release_gate.py` refuses to pass a live audit unless
`desktop/release-installer-allowlist.json` exists, carries exactly six fields, names the
built installer's exact SHA-256, and is backed by exactly one COMMITTED Rule 1 work order
whose `copy_file` action targets that path with a matching `source_sha256`.

This tool only STAGES the file and reports the hash to put in that work order. It
deliberately does not write into `desktop/` -- that write is the reviewed action, and a
tool that performed it would route around the approval it exists to serve.

`stage` produces the legacy schema /1 (wrapper-hash) allowlist. `stage-source` produces the
schema /2 allowlist the gate verifies today: it binds the reviewable source digest plus the
wrapper-config digest, computed by the SAME build-stamp functions the gate recomputes, and it
refuses to stage unless the build attestation proves the installer on disk was built from
exactly that source. Before it existed the /2 file was assembled by hand every cycle.

Usage
-----
    python tools/skynet_desktop_installer_allowlist.py stage --json
    python tools/skynet_desktop_installer_allowlist.py stage-source --out <run-dir>/release-installer-allowlist.json --json
    python tools/skynet_desktop_installer_allowlist.py verify --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / "desktop"
PACKAGE = DESKTOP / "package.json"
LIVE_ALLOWLIST = DESKTOP / "release-installer-allowlist.json"
SCHEMA = "skynet_desktop_installer_allowlist/1"
FIELDS = ("schema", "productName", "version", "distributionMode", "installerName",
          "installerSha256")
SOURCE_SCHEMA = "skynet_desktop_installer_allowlist/2"
SOURCE_FIELDS = ("schema", "productName", "version", "distributionMode", "installerName",
                 "sourceDigest", "wrapperConfigDigest")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_package() -> dict[str, Any]:
    return json.loads(PACKAGE.read_text(encoding="utf-8"))


def installer_path(package: dict[str, Any]) -> Path:
    policy = package.get("skynetRelease") or {}
    version = str(package.get("version") or "")
    suffix = "-unsigned" if policy.get("distributionMode") == "unsigned" else ""
    return DESKTOP / "dist" / f"Skynet Desktop Setup {version}{suffix}.exe"


def build_allowlist(package: dict[str, Any], installer: Path) -> dict[str, Any]:
    policy = package.get("skynetRelease") or {}
    # Field ORDER is not what the gate checks -- it compares the key SET and each value --
    # but keeping it stable keeps the reviewed bytes diffable across builds.
    return {
        "schema": SCHEMA,
        "productName": "Skynet Desktop",
        "version": str(package.get("version") or ""),
        "distributionMode": policy.get("distributionMode"),
        "installerName": installer.name,
        "installerSha256": sha256_file(installer),
    }


def cmd_stage(args: argparse.Namespace) -> int:
    package = load_package()
    installer = installer_path(package)
    if not installer.is_file():
        result = {
            "ok": False,
            "error": "installer_not_built",
            "expected": str(installer),
            "hint": "run: npm run build:installer  (inside desktop/)",
        }
        print(json.dumps(result, indent=2) if args.json else result["error"])
        return 2
    allowlist = build_allowlist(package, installer)
    staged = Path(args.out).resolve() if args.out else (
        ROOT / "data" / "runs" / "skynet_desktop_release_20260804" / "release-installer-allowlist.json"
    )
    if _inside(staged, DESKTOP):
        result = {"ok": False, "error": "staged_path_inside_desktop"}
        print(json.dumps(result, indent=2) if args.json else result["error"])
        return 2
    staged.parent.mkdir(parents=True, exist_ok=True)
    # Written with NO leading whitespace on any line. The gate only json.loads() this, so
    # indentation is irrelevant to it -- but the advisor harness challenges a reviewer to
    # quote one exact line back, and an indented line failed exact matching three times in
    # a row while the reviewers themselves approved. Formatting the file so every line
    # starts at column 0 removes the ambiguity instead of re-rolling the dice.
    payload = "{\n" + ",\n".join(
        f'{json.dumps(key)}: {json.dumps(value)}' for key, value in allowlist.items()
    ) + "\n}\n"
    staged.write_text(payload, encoding="utf-8", newline="\n")
    result = {
        "ok": True,
        "staged_path": str(staged),
        "staged_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "installer": str(installer),
        "installer_sha256": allowlist["installerSha256"],
        "installer_bytes": installer.stat().st_size,
        "allowlist": allowlist,
        "next": (
            "submit a Rule 1 work order whose copy_file action has "
            f"path={LIVE_ALLOWLIST} and source_sha256=<staged_sha256>"
        ),
    }
    print(json.dumps(result, indent=2) if args.json else result["installer_sha256"])
    return 0


def build_source_allowlist(package: dict[str, Any], source_root: Path | None = None) -> dict[str, Any]:
    """The schema /2 record, derived by the gate's own digest functions.

    A private copy of the hashing rules would drift and approve bytes the gate then
    recomputes differently, so both digests come from skynet_desktop_build_stamp.
    """
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from tools import skynet_desktop_build_stamp as build_stamp

    root = source_root if source_root is not None else DESKTOP
    policy = package.get("skynetRelease") or {}
    version = str(package.get("version") or "")
    source_digest, _ = build_stamp.compute_source_digest(root)
    wrapper_digest, _ = build_stamp.compute_wrapper_config_digest(package, root)
    return {
        "schema": SOURCE_SCHEMA,
        "productName": "Skynet Desktop",
        "version": version,
        "distributionMode": policy.get("distributionMode"),
        "installerName": build_stamp.installer_name(version, policy.get("distributionMode")),
        "sourceDigest": source_digest,
        "wrapperConfigDigest": wrapper_digest,
    }


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def cmd_stage_source(args: argparse.Namespace) -> int:
    package = load_package()
    allowlist = build_source_allowlist(package)
    installer = DESKTOP / "dist" / allowlist["installerName"]
    attestation_path = DESKTOP / "release-build-attestation.json"
    errors: list[str] = []
    attestation: dict[str, Any] = {}
    if not installer.is_file():
        errors.append("installer_not_built")
    if attestation_path.is_file():
        try:
            attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            errors.append("build_attestation_unparsable")
    else:
        errors.append("build_attestation_missing")
    installer_sha256 = sha256_file(installer) if installer.is_file() else None
    if attestation:
        # Approval must name the source the installer on disk was ACTUALLY built from. A
        # source edit after the build leaves a digest no shipped byte corresponds to.
        for field in ("version", "sourceDigest", "wrapperConfigDigest", "installerName"):
            if attestation.get(field) != allowlist.get(field):
                errors.append(f"build_attestation_{field}_mismatch")
        if attestation.get("installerBuilt") is not True:
            errors.append("build_attestation_installer_not_built")
        if installer_sha256 and attestation.get("installerSha256") != installer_sha256:
            errors.append("build_attestation_installer_sha256_mismatch")
    staged = Path(args.out).resolve() if args.out else (
        ROOT / "data" / "runs" / "skynet_desktop_release_20260804" / "release-installer-allowlist.json"
    )
    if _inside(staged, DESKTOP):
        errors.append("staged_path_inside_desktop")
    if errors:
        result = {"ok": False, "errors": errors, "allowlist": allowlist,
                  "installer": str(installer), "installer_sha256": installer_sha256}
        print(json.dumps(result, indent=2) if args.json else ",".join(errors))
        return 2
    payload = json.dumps(allowlist, indent=2) + "\n"
    staged.parent.mkdir(parents=True, exist_ok=True)
    staged.write_text(payload, encoding="utf-8", newline="\n")
    staged_sha256 = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    live_sha256 = sha256_file(LIVE_ALLOWLIST) if LIVE_ALLOWLIST.is_file() else None
    result = {
        "ok": True,
        "staged_path": str(staged),
        "staged_sha256": staged_sha256,
        "allowlist": allowlist,
        "installer": str(installer),
        "installer_sha256": installer_sha256,
        "installer_bytes": installer.stat().st_size,
        "build_id": attestation.get("buildId"),
        "live_allowlist_sha256": live_sha256,
        # The exact action the Rule 1 work order must carry; the gate matches source_sha256
        # against these staged FILE bytes.
        "rule1_copy_file_action": {
            "tool": "copy_file",
            "arguments": {
                "source": str(staged),
                "path": str(LIVE_ALLOWLIST),
                "source_sha256": staged_sha256,
                "target_sha256": live_sha256,
                "expect_target_absent": live_sha256 is None,
            },
        },
    }
    print(json.dumps(result, indent=2) if args.json else staged_sha256)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    package = load_package()
    installer = installer_path(package)
    errors: list[str] = []
    allowlist: dict[str, Any] = {}
    if not LIVE_ALLOWLIST.is_file():
        errors.append("allowlist_missing")
    else:
        try:
            allowlist = json.loads(LIVE_ALLOWLIST.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"allowlist_unparsable:{exc}")
    if allowlist:
        if set(allowlist) != set(FIELDS):
            errors.append("allowlist_fields_not_exact")
        expected = build_allowlist(package, installer) if installer.is_file() else {}
        for key, value in expected.items():
            if key == "installerSha256":
                continue
            if allowlist.get(key) != value:
                errors.append(f"allowlist_{key}_mismatch")
        if installer.is_file() and allowlist.get("installerSha256") != expected.get("installerSha256"):
            errors.append("installer_hash_not_allowlisted")
    if not installer.is_file():
        errors.append("installer_not_built")
    result = {
        "ok": not errors,
        "allowlist_path": str(LIVE_ALLOWLIST),
        "installer": str(installer),
        "errors": errors,
    }
    print(json.dumps(result, indent=2) if args.json else ("ok" if not errors else str(errors)))
    return 0 if not errors else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Stage/verify the desktop installer allowlist")
    sub = parser.add_subparsers(dest="command", required=True)
    stage = sub.add_parser("stage", help="hash the built installer and stage the allowlist")
    stage.add_argument("--out")
    stage.add_argument("--json", action="store_true")
    stage.set_defaults(func=cmd_stage)
    stage_source = sub.add_parser(
        "stage-source", help="stage the schema /2 source-bound allowlist for the built installer"
    )
    stage_source.add_argument("--out")
    stage_source.add_argument("--json", action="store_true")
    stage_source.set_defaults(func=cmd_stage_source)
    verify = sub.add_parser("verify", help="check the live allowlist against the built installer")
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

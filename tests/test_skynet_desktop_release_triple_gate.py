from __future__ import annotations

import importlib.util
import json
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "skynet_desktop_release_triple_gate.py"
POLICY_PATH = ROOT / "data" / "skynet_desktop_release_verification_policy.json"

spec = importlib.util.spec_from_file_location("desktop_triple_gate", MODULE_PATH)
gate = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(gate)


def test_policy_permanently_requires_at_least_three_full_passes():
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    assert policy["minimum_passes"] >= 3
    assert policy["default_passes"] >= 3
    assert policy["single_pass_is_diagnostic_only"] is True
    required = policy["requirements"]
    for key in (
        "unsigned_preflight_each_pass",
        "fresh_nsis_install_each_pass",
        "ui_launch_each_pass",
        "windows_search_identity_each_pass",
        "uninstall_cleanup_each_pass",
        "installer_capabilities_each_pass",
        "authenticode_not_signed_each_pass",
        "terminal_skynet_cli_preserved_each_pass",
        "independent_post_pass_residue_probe",
        "cross_pass_artifact_identity_stable",
        "cross_pass_payload_identity_stable",
    ):
        assert required[key] is True


def test_convergence_rejects_any_identity_drift():
    baseline = {key: "same" for key in gate.IDENTITY_KEYS}
    rows = [dict(baseline), dict(baseline), dict(baseline)]
    assert gate.convergence_issues(rows) == []
    rows[2]["embedded_app_asar_sha256"] = "different"
    assert gate.convergence_issues(rows) == [
        "pass_3_identity_drift:embedded_app_asar_sha256"
    ]


def test_empty_convergence_never_earns_credit():
    assert gate.convergence_issues([]) == ["no_passes"]


def test_release_verification_serializes_the_complete_transaction(monkeypatch, tmp_path):
    events = []

    @contextmanager
    def fake_lock(path, *, timeout_s):
        events.append(("enter", path, timeout_s))
        yield
        events.append(("exit", path))

    def fake_run_once(passes, receipt_path):
        events.append(("run", passes, receipt_path))
        return {"ok": True}

    monkeypatch.setattr(gate, "interprocess_file_lock", fake_lock)
    monkeypatch.setattr(gate, "_run_once", fake_run_once)
    receipt = tmp_path / "receipt.json"

    assert gate.run(3, receipt) == {"ok": True}
    assert events == [
        ("enter", gate.VERIFICATION_LOCK_TARGET, gate.VERIFICATION_LOCK_TIMEOUT_S),
        ("run", 3, receipt),
        ("exit", gate.VERIFICATION_LOCK_TARGET),
    ]


def test_package_routes_canonical_release_verification_through_triple_gate():
    package = json.loads((ROOT / "desktop" / "package.json").read_text(encoding="utf-8"))
    assert package["scripts"]["verify:release"] == "python ../tools/skynet_desktop_release_gate.py"
    assert package["scripts"]["pack"].endswith("npm run verify:release")


def test_canonical_release_cli_delegates_to_triple_gate_and_inner_pass_is_private():
    source = (ROOT / "tools" / "skynet_desktop_release_gate.py").read_text(encoding="utf-8")
    assert "SKYNET_DESKTOP_RELEASE_INNER_PASS" in source
    assert "skynet_desktop_release_triple_gate.py" in source
    assert "return main()" in source


def test_slow_installer_has_time_for_cleanup_and_cannot_earn_credit_on_timeout(monkeypatch, tmp_path):
    from tools import skynet_desktop_release_gate as raw
    install = tmp_path / "installer.exe"
    install.write_bytes(b"frozen")
    monkeypatch.setattr(gate, "installer_path", lambda: install)
    monkeypatch.setattr(gate.shutil, "which", lambda _: "node")
    calls = []

    def timeout(command, cwd, timeout, label, env=None):
        if label.startswith("unsigned_preflight"):
            return {}
        calls.append((label, timeout))
        raise TimeoutError("simulated NSIS timeout")

    monkeypatch.setattr(gate, "run_json", timeout)
    result = gate._run_once(3, tmp_path / "receipt.json")
    assert calls[0][0] == "release_gate_pass_1"
    assert calls[0][1] > 240 + 240 + 180
    assert calls[0][1] >= raw.NSIS_INSTALL_TIMEOUT_S + 240 + 180 + 240
    assert gate.verification_timeout(3) >= gate.VERIFICATION_LOCK_TIMEOUT_S + 3 * (60 + calls[0][1] + 60)
    assert gate.verification_timeout(4) > gate.verification_timeout(3)
    assert not result["ok"] and not result["promotion_eligible"]
    assert result["completed_passes"] == 0
    assert "simulated NSIS timeout" in str(result["issues"])

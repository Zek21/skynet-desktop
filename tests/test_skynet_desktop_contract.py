"""Static security and installable-packaging contract for the Electron desktop shell.

SCOPE, stated plainly because a previous review correctly objected that these test names
claimed more than their bodies prove: most checks here are SUBSTRING and JSON-STRUCTURE
assertions over the shipped source. They are a narrow static regression guard. They show
that a dangerous token is absent and a required token is present; they do NOT execute the
renderer, exercise IPC, or prove runtime behaviour. Test names carry "source" or
"statically" wherever that is all they establish.

The two checks that do verify real properties are the structured JSON assertions over
package.json / package-lock.json, and `node --check`, which parses every shipped module.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


def _find_repo_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        public_root = (candidate / "README.md").is_file() and (
            candidate / "LICENSE"
        ).is_file()
        internal_root = (
            candidate / "data" / "skynet_system_registry.json"
        ).is_file()
        if (candidate / "desktop" / "main.js").is_file() and (
            public_root or internal_root
        ):
            return candidate
    raise RuntimeError(f"Skynet Desktop repository root not found from {start}")


REPO_ROOT = _find_repo_root(Path(__file__).resolve())
ROOT = REPO_ROOT
DESKTOP = REPO_ROOT / "desktop"
CANDIDATE_PACKAGE = ROOT / "desktop" / "package.json"
CANDIDATE_PACKAGE_LOCK = ROOT / "desktop" / "package-lock.json"


def read(relative: str) -> str:
    return (DESKTOP / relative).read_text(encoding="utf-8")


def test_renderer_source_statically_contains_no_sidecar_authority_tokens():
    preload = read("preload.js")
    renderer = read("renderer/app.js")
    assert "X-Skynet-Token" not in preload
    assert "X-Skynet-Token" not in renderer
    assert "boot.token" not in preload
    assert "boot.port" not in preload
    assert "fetch(" not in renderer
    assert "EventSource(" not in renderer
    assert ".innerHTML" not in renderer
    assert "bridge.api" in renderer and "bridge.chat" in renderer
    assert "result.terminalFrames.forEach" in preload


def test_main_source_statically_declares_the_http_client_and_ipc_allowlist():
    main = read("main.js")
    assert "require('http')" in main
    assert "JSON_ROUTES" in main
    for route in ("/health", "/lanes", "/sessions", "/session", "/provider"):
        assert route in main
    assert "path: '/chat'" in main
    assert "'X-Skynet-Token': boot.token" in main
    assert "isTrustedRenderer(win, event)" in main
    assert "skynet:restart-sidecar" in main
    assert "sender.send('skynet:chat-frame', { streamId, frame })" in main
    assert "terminalFrames.push(frame)" not in main
    assert "windows_job_object" in main
    assert "/^https:\\/\\//i" in main


def test_csp_source_statically_declares_no_renderer_network_surface():
    html = read("renderer/index.html")
    renderer = read("renderer/app.js")
    assert "connect-src 'none'" in html
    assert "object-src 'none'" in html
    assert 'id="stopBtn"' not in html
    assert "controller.abort" not in renderer
    assert "stopStreaming" not in renderer


def test_renderer_source_statically_declares_outcome_modes_and_advanced_routes():
    renderer = read("renderer/app.js")
    for mode in ("Fast", "Best", "Code", "Research"):
        assert f"label: '{mode}'" in renderer
    assert "pendingProvider: 'council'" in renderer
    assert "Advanced routes" in renderer
    assert "Activity" in renderer


def test_orchestration_toggle_row_board_and_payload_markers_are_present():
    """The drag board became row lists on 2026-08-05 so one model can fill several rows
    (owner: "cant use the same model for one row"). The toggle and the payload survive."""
    html = read("renderer/index.html")
    renderer = read("renderer/app.js")
    for marker in ('id="orchestrationToggle"', 'id="orchestratorRows"',
                   'id="workerRows"', 'id="advisorRows"'):
        assert marker in html
    assert "payload.orchestration" in renderer
    assert "skynet.orchestration.v2" in renderer
    assert "can_orchestrate" in renderer


def test_package_declares_explicit_unsigned_portable_release_with_pinned_capabilities():
    package = json.loads(CANDIDATE_PACKAGE.read_text(encoding="utf-8"))
    package_lock = json.loads(CANDIDATE_PACKAGE_LOCK.read_text(encoding="utf-8"))
    assert package_lock["name"] == package["name"]
    assert package_lock["version"] == package["version"]
    assert package_lock["packages"][""]["name"] == package["name"]
    assert package_lock["packages"][""]["version"] == package["version"]
    assert package_lock["packages"][""]["devDependencies"] == package["devDependencies"]
    assert "electron" in package["devDependencies"]
    assert "electron-builder" in package["devDependencies"]
    assert package["productName"] == "Skynet Desktop"
    assert package["version"] == "0.1.6"
    assert package["scripts"]["dist"] == "electron-builder --win --dir"
    # The canonical build routes through the STAMPING driver. A bare `electron-builder --win`
    # identifies its output by version string alone, which is how two different payloads both
    # shipped as 0.1.1; the driver bakes a content-derived build id into the artifact instead.
    assert package["scripts"]["build:installer"] == "python ../tools/skynet_desktop_build.py"
    assert package["build"]["nsis"]["include"] == "nsis/installer.nsh"
    assert package["scripts"]["pack"] == "npm run verify:unsigned-ready && npm run build:installer && npm run verify:release"
    assert "skynet_desktop_release_gate.py" in package["scripts"]["verify:release"]
    build = package["build"]
    assert build["forceCodeSigning"] is False
    # forceCodeSigning=False only declines to REQUIRE signing; signExecutable=False is
    # what actually skips it, so an "unsigned" release must declare it.
    assert build["win"]["signExecutable"] is False
    policy = package["skynetRelease"]
    assert policy["distributionMode"] == "unsigned"
    assert policy["electronVersion"] == "43.2.0"
    assert policy["electronBuilderVersion"] == "26.15.3"
    assert policy["appUserModelId"] == build["appId"] == "ai.skynet.desktop"
    assert policy["electronReferenceExeSha256"] == "8593db40c0c6e5e3c4b6b0a225b1dc9a549ecdf10f6cf2010cf5b6ce869ce07f"
    assert policy["electronReferenceTreeSha256"] == "9bd20da8b09482a8dbdef46d83ff3d3e480421b8dc1f9c5bd996b08878e41cf5"
    assert "lib/**/*" in build["files"]
    assert build["extraResources"] == [
        {"from": "../tools/chrome_bridge/cdp.py", "to": "capabilities/chrome_cdp.py"},
        {"from": "../tools/chrome_bridge/cdp_pipe.cjs", "to": "capabilities/chrome_cdp_pipe.cjs"},
    ]
    assert "release-installer-allowlist.json" not in build["files"]
    assert build["win"]["target"] == ["nsis"]
    assert build["win"]["executableName"] == "Skynet Desktop"
    assert build["nsis"]["allowToChangeInstallationDirectory"] is True
    assert build["nsis"]["shortcutName"] == "Skynet Desktop"
    # Professional, URL-safe public download name: no spaces (they become %20 in every URL)
    # and no build plumbing leaking to end users.
    assert build["nsis"]["artifactName"] == "Skynet-Desktop-Setup-${version}-x64.${ext}"
    assert build["nsis"]["perMachine"] is False
    assert build["nsis"]["runAfterFinish"] is True
    assert "skynetMachine" not in package
    main = read("main.js")
    assert "EXPECTED_MACHINE_ROOT" not in main
    assert "repo-machine" not in main
    assert "PortableRuntime" in main
    assert "discoverRepoRoot" in main
    assert "const REPO_ROOT = app.isPackaged ? null" in main
    assert "let backendKind = REPO_ROOT ? 'repo' : 'portable'" in main
    assert "sender.send('skynet:chat-frame', { streamId, frame })" in main
    assert "terminalFrames.push(frame)" not in main
    renderer = read("renderer/app.js")
    assert "/cli/install" in renderer
    assert "function installControl(lane, id)" in renderer
    assert "label: 'Audit'" in renderer
    assert "payload.audit = state.activeMode === 'audit'" in renderer
    portable = read("lib/portable_runtime.js")
    assert "skynet.desktop.audit_run.v1" in portable
    assert "approval: false" in portable
    assert "verifyPortableEvidenceManifest" in portable


def test_all_javascript_parses_with_node():
    for relative in ("main.js", "preload.js", "renderer/app.js", "lib/sidecar_runtime.js", "lib/portable_runtime.js"):
        result = subprocess.run(
            ["node", "--check", str(DESKTOP / relative)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr

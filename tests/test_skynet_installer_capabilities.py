import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


def _repo_root() -> Path:
    current = Path(__file__).resolve().parent
    for candidate in (current, *current.parents):
        if (candidate / "tools" / "skynet_installer_capabilities.py").is_file():
            return candidate
    raise RuntimeError("repository root not found from test path")


ROOT = _repo_root()
CAP_PATH = Path(os.environ.get("SKYNET_CAPABILITIES_PATH", ROOT / "tools" / "skynet_installer_capabilities.py"))
INSTALL_CJS = Path(os.environ.get("SKYNET_INSTALL_CJS_PATH", ROOT / "Skynet" / "cli" / "install.cjs"))
PIPE_CONNECTOR_CJS = Path(os.environ.get(
    "SKYNET_PIPE_CONNECTOR_CJS_PATH", ROOT / "tools" / "chrome_bridge" / "cdp_pipe.cjs"
))
INSTALLER_NSH = Path(os.environ.get("SKYNET_INSTALLER_NSH_PATH", ROOT / "desktop" / "nsis" / "installer.nsh"))
PACKAGE_JSON = Path(os.environ.get("SKYNET_DESKTOP_PACKAGE_PATH", ROOT / "desktop" / "package.json"))
CONNECTOR_SOURCE = ROOT / "tools" / "chrome_bridge" / "cdp.py"

spec = importlib.util.spec_from_file_location("skynet_installer_capabilities_candidate", CAP_PATH)
cap = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(cap)


class TestTruthStates(unittest.TestCase):
    def test_unknown_never_counts_as_ready(self):
        rows = [
            {"capability": "cdp", "state": cap.UNKNOWN, "evidence": "x"},
            {"capability": "vision", "state": cap.PRESENT, "evidence": "y"},
        ]
        summary = cap.summarize(rows, ("cdp", "vision"))
        self.assertFalse(summary["ready"])
        self.assertEqual(summary["required_unknown"], ["cdp"])

    def test_absent_cli_is_informational_not_an_installer_gate(self):
        rows = [
            {"capability": name, "state": cap.PRESENT, "evidence": "ok"}
            for name in cap.INSTALL_REQUIRED
        ]
        rows.append({"capability": "cli:claude", "state": cap.ABSENT, "evidence": "missing"})
        summary = cap.summarize(rows, cap.INSTALL_REQUIRED)
        self.assertTrue(summary["ready"])
        self.assertIn("cli:claude", summary["absent"])
        self.assertNotIn("cli:claude", summary["needs_action"])

    def test_every_required_capability_must_exist(self):
        rows = [{"capability": "vision", "state": cap.PRESENT, "evidence": "ok"}]
        summary = cap.summarize(rows, ("vision", "cdp_pipe"))
        self.assertFalse(summary["ready"])
        self.assertEqual(summary["required_unknown"], ["cdp_pipe"])


class TestCdpDetection(unittest.TestCase):
    def test_timeout_is_unknown(self):
        with mock.patch.object(cap, "_which", return_value=None), mock.patch.object(
            cap, "_probe_port", return_value=None
        ):
            self.assertEqual(cap.detect_cdp()["state"], cap.UNKNOWN)

    def test_open_non_devtools_socket_is_not_present(self):
        with mock.patch.object(cap, "_which", return_value=None), mock.patch.object(
            cap, "_probe_port", return_value=True
        ), mock.patch.object(cap, "_is_cdp_endpoint", return_value=False):
            self.assertNotEqual(cap.detect_cdp()["state"], cap.PRESENT)

    def test_devtools_endpoint_is_present(self):
        with mock.patch.object(cap, "_probe_port", return_value=True), mock.patch.object(
            cap, "_is_cdp_endpoint", return_value=True
        ):
            result = cap.detect_cdp((9444,))
        self.assertEqual(result["state"], cap.PRESENT)
        self.assertIn("/json/version", result["evidence"])


class TestRealVisionDecode(unittest.TestCase):
    def test_probe_forces_pixel_decode(self):
        completed = subprocess.CompletedProcess([], 0, "12.3.0 1 1\n", "")
        with mock.patch.object(cap.subprocess, "run", return_value=completed) as run:
            result = cap.detect_vision("python")
        self.assertEqual(result["state"], cap.PRESENT)
        code = run.call_args.args[0][2]
        self.assertIn("PIL.Image.open", code)
        # Image.open is lazy; load() is the proof that decoder code consumed pixels.
        self.assertIn("im.load()", code)

    def test_live_probe_never_calls_dimensions_vision_without_decoder(self):
        result = cap.detect_vision()
        self.assertIn(result["state"], (cap.PRESENT, cap.ABSENT, cap.UNKNOWN))
        if result["state"] == cap.PRESENT:
            self.assertIn("decoded a 1x1 PNG", result["evidence"])

    def test_decoded_pixels_with_wrong_pillow_version_are_not_ready(self):
        completed = subprocess.CompletedProcess([], 0, "11.0.0 1 1\n", "")
        with mock.patch.object(cap.subprocess, "run", return_value=completed):
            result = cap.detect_vision("python")
        self.assertEqual(result["state"], cap.ABSENT)
        self.assertIn(cap.PILLOW_VERSION, result["evidence"])


class TestPackagedArtifacts(unittest.TestCase):
    def test_exact_tcp_connector_hash_is_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(CONNECTOR_SOURCE, root / "chrome_cdp.py")
            self.assertEqual(cap.detect_cdp_connector(root)["state"], cap.PRESENT)
            (root / "chrome_cdp.py").write_text("tampered", encoding="utf-8")
            self.assertEqual(cap.detect_cdp_connector(root)["state"], cap.ABSENT)

    def test_exact_pipe_connector_hash_is_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(PIPE_CONNECTOR_CJS, root / "chrome_cdp_pipe.cjs")
            self.assertEqual(cap.detect_cdp_pipe_connector(root)["state"], cap.PRESENT)
            with (root / "chrome_cdp_pipe.cjs").open("ab") as stream:
                stream.write(b"\n// tamper")
            self.assertEqual(cap.detect_cdp_pipe_connector(root)["state"], cap.ABSENT)


class TestExplicitAttachLane(unittest.TestCase):
    def test_port_zero_profile_must_have_endpoint_and_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp)
            root = local / "Install" / "resources" / "capabilities"
            profile = local / "Skynet" / "ChromeAttach" / "Active"
            profile.mkdir(parents=True)
            (profile / "DevToolsActivePort").write_text(
                "61234\n/devtools/browser/opaque-token\n", encoding="utf-8"
            )
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), mock.patch.object(
                cap, "_is_cdp_endpoint", return_value=True
            ):
                result = cap.detect_cdp_attach(root)
        self.assertEqual(result["state"], cap.PRESENT)
        self.assertEqual(result["detail"]["port"], 61234)
        self.assertTrue(result["detail"]["websocket_token_present"])
        self.assertNotIn("opaque-token", json.dumps(result))
        self.assertIn("same OS user", result["detail"]["same_user_risk"])

    def test_missing_active_port_is_absent(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"LOCALAPPDATA": tmp}
        ):
            result = cap.detect_cdp_attach(Path(tmp) / "capabilities")
        self.assertEqual(result["state"], cap.ABSENT)


class TestOwnedPipeLane(unittest.TestCase):
    def _tree(self, root):
        cap_root = root / "install" / "resources" / "capabilities"
        cap_root.mkdir(parents=True)
        shutil.copyfile(PIPE_CONNECTOR_CJS, cap_root / "chrome_cdp_pipe.cjs")
        application = root / "install" / "Skynet Desktop.exe"
        browser = root / "chrome.exe"
        application.write_bytes(b"app")
        browser.write_bytes(b"chrome")
        return cap_root, application, browser

    def test_pipe_requires_browser_get_version_and_profile_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cap_root, application, browser = self._tree(base)
            completed = subprocess.CompletedProcess(
                [], 0,
                json.dumps({
                    "ok": True, "transport": "pipe", "product": "Chrome/150",
                    "protocolVersion": "1.3",
                }) + "\n",
                "",
            )
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(base)}), mock.patch.object(
                cap.subprocess, "run", return_value=completed
            ) as run:
                result = cap.detect_cdp_pipe(cap_root, application, browser)
        self.assertEqual(result["state"], cap.PRESENT)
        self.assertEqual(result["detail"]["product"], "Chrome/150")
        self.assertEqual(run.call_args.kwargs["env"]["ELECTRON_RUN_AS_NODE"], "1")

    def test_pipe_filename_or_zero_exit_without_protocol_response_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cap_root, application, browser = self._tree(base)
            completed = subprocess.CompletedProcess([], 0, "{}\n", "")
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(base)}), mock.patch.object(
                cap.subprocess, "run", return_value=completed
            ):
                result = cap.detect_cdp_pipe(cap_root, application, browser)
        self.assertEqual(result["state"], cap.ABSENT)


@unittest.skipUnless(shutil.which("node"), "Node is required for JavaScript artifact coverage")
class TestJavascriptArtifacts(unittest.TestCase):
    def _node(self, source):
        return subprocess.run(
            [shutil.which("node"), "-e", source],
            capture_output=True, text=True, timeout=30, check=False,
        )

    def test_require_has_no_postinstall_side_effect_and_exports_functions(self):
        result = self._node(
            f"const m=require({json.dumps(str(INSTALL_CJS))});"
            "console.log(typeof m.provisionVision, typeof m.runPipeConnector, typeof m.runAttachLauncher);"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "function undefined undefined")
        self.assertNotIn("postinstall", result.stderr)

    def test_pipe_connector_is_separate_and_has_no_postinstall_lifecycle(self):
        result = self._node(
            f"const m=require({json.dumps(str(PIPE_CONNECTOR_CJS))});"
            "console.log(typeof m.runPipeConnector, typeof m.runAttachLauncher, typeof m.provisionVision);"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "function function undefined")
        connector = PIPE_CONNECTOR_CJS.read_text(encoding="utf-8")
        self.assertNotIn("Pillow", connector)
        self.assertNotIn("postinstall", connector.casefold())

    def test_absent_vision_is_provisioned_then_redecoded(self):
        script = f"""
const m=require({json.dumps(str(INSTALL_CJS))});
let decode=0, pip=0;
const fake=(exe,args)=>{{
  if(args[0]==='-c'){{ decode++; return decode===1 ? {{status:1,stdout:'',stderr:'ModuleNotFoundError'}} : {{status:0,stdout:'12.3.0 1 1\\n',stderr:''}}; }}
  if(args[0]==='-m' && args[1]==='pip'){{ pip++; return {{status:0,stdout:'ok',stderr:''}}; }}
  return {{status:1,stdout:'',stderr:'unexpected'}};
}};
const r=m.provisionVision('python',fake);
console.log(JSON.stringify({{r,decode,pip}}));
"""
        result = self._node(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["pip"], 1)
        self.assertEqual(payload["decode"], 2)
        self.assertTrue(payload["r"]["provisioned"])

    def test_unknown_vision_does_not_trigger_destructive_reinstall(self):
        script = f"""
const m=require({json.dumps(str(INSTALL_CJS))});
let calls=[];
const fake=(exe,args)=>{{ calls.push(args); return {{status:2,stdout:'',stderr:'decoder crashed'}}; }};
const r=m.provisionVision('python',fake);
console.log(JSON.stringify({{r,calls}}));
"""
        result = self._node(script)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["r"]["state"], "unknown")
        self.assertEqual(len(payload["calls"]), 1)

    def test_profiles_outside_owned_roots_are_rejected(self):
        result = self._node(
            f"const m=require({json.dumps(str(PIPE_CONNECTOR_CJS))});"
            "console.log(m.containedPipeProfile('C:/Windows'), m.containedAttachProfile('C:/Windows'));"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "false false")


class TestInstallerAndPackageWiring(unittest.TestCase):
    def setUp(self):
        self.nsis = INSTALLER_NSH.read_text(encoding="utf-8")
        self.package = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
        self.install_cjs = INSTALL_CJS.read_text(encoding="utf-8")
        self.cjs = PIPE_CONNECTOR_CJS.read_text(encoding="utf-8")

    def test_asar_files_are_unchanged_and_extra_resources_are_exact(self):
        build = self.package["build"]
        self.assertEqual(build["files"], [
            "main.js", "preload.js", "lib/**/*", "renderer/**/*", "build/**/*",
        ])
        self.assertEqual(build["extraResources"], [
            {"from": "../tools/chrome_bridge/cdp.py", "to": "capabilities/chrome_cdp.py"},
            {"from": "../tools/chrome_bridge/cdp_pipe.cjs", "to": "capabilities/chrome_cdp_pipe.cjs"},
        ])

    def test_manifest_hashes_match_exact_sources(self):
        contract = self.package["skynetRelease"]["installerCapabilities"]
        self.assertEqual(contract["connector"]["sha256"], cap._sha256(CONNECTOR_SOURCE))
        self.assertEqual(contract["pipeConnector"]["sha256"], cap._sha256(PIPE_CONNECTOR_CJS))
        self.assertIn(contract["connector"]["sha256"], self.nsis)
        self.assertIn(contract["pipeConnector"]["sha256"], self.nsis)

    def test_nsis_provisions_and_reproves_real_decode(self):
        self.assertIn(f"Pillow==${{SKYNET_PILLOW_VERSION}}", self.nsis)
        self.assertGreaterEqual(self.nsis.count("im.load()"), 2)
        self.assertIn("--only-binary=:all:", self.nsis)
        self.assertNotIn("embedded python", self.nsis.casefold())

    def test_blank_machine_bootstraps_os_managed_python_without_a_terminal(self):
        self.assertIn("winget.exe", self.nsis)
        self.assertIn("Python.Python.3.13", self.nsis)
        self.assertIn("--silent", self.nsis)
        self.assertIn("PIL.__version__=='${SKYNET_PILLOW_VERSION}'", self.nsis)

    def test_both_pipe_and_explicit_attach_lanes_are_real(self):
        self.assertIn("--cdp-pipe-smoke", self.nsis)
        self.assertIn("Browser.getVersion", self.nsis)
        self.assertIn("stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe']", self.cjs)
        self.assertIn("--remote-debugging-port=0", self.cjs)
        self.assertIn("DevToolsActivePort", self.cjs)
        self.assertIn("same_user_devtoolsactiveport_polling", self.cjs)

    def test_install_smokes_retry_once_without_changing_profile_scope(self):
        attach_command = (
            'nsExec::ExecToStack `"$INSTDIR\\Skynet Desktop.exe" '
            '"${SKYNET_PIPE_CONNECTOR}" --cdp-attach-launch'
        )
        pipe_command = (
            'nsExec::ExecToStack `"$INSTDIR\\Skynet Desktop.exe" '
            '"${SKYNET_PIPE_CONNECTOR}" --cdp-pipe-smoke'
        )
        self.assertEqual(self.nsis.count(attach_command), 2)
        self.assertEqual(self.nsis.count(pipe_command), 2)
        self.assertIn('--profile "${SKYNET_ATTACH_PROFILE}"', self.nsis)
        self.assertIn('--profile "${SKYNET_PIPE_ROOT}\\InstallSmoke"', self.nsis)

    def test_default_profile_and_broad_chrome_kill_are_forbidden(self):
        combined = (self.nsis + self.cjs).casefold()
        self.assertNotIn("google\\chrome\\user data", combined)
        self.assertNotIn("taskkill /im chrome.exe", combined)
        self.assertIn("stop only", combined)
        self.assertIn("skynet\\chromeattach", combined)

    def test_uninstall_and_next_launch_clean_owned_profiles(self):
        self.assertIn("fs.rmSync(profile, { recursive: true, force: true })", self.cjs)
        self.assertIn("!insertmacro SkynetStopOwnedChrome", self.nsis)
        self.assertIn("!insertmacro SkynetRemoveOwnedChromeRoots", self.nsis)
        self.assertIn("Join-Path $$base 'ChromeAttach'", self.nsis)
        self.assertIn("Join-Path $$base 'ChromePipe'", self.nsis)
        self.assertIn("Remove-Item -LiteralPath $$root -Recurse -Force", self.nsis)

    def test_npm_postinstall_now_calls_real_provisioning(self):
        self.assertIn("provisionVision(pythonExe", self.install_cjs)
        self.assertIn("checkCapabilities(pythonExe, { provision: repoOk })", self.install_cjs)
        self.assertIn("if (require.main === module)", self.install_cjs)
        self.assertNotIn("runPipeConnector", self.install_cjs)
        self.assertNotIn("runAttachLauncher", self.install_cjs)


if __name__ == "__main__":
    unittest.main()

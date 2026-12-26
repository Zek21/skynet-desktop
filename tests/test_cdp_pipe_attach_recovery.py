from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CONNECTOR = ROOT / "tools" / "chrome_bridge" / "cdp_pipe.cjs"


def _source() -> str:
    return CONNECTOR.read_text(encoding="utf-8")


def test_attach_reset_converges_on_exact_owned_profile():
    source = _source()
    exact_profile_match = "Where-Object { $_.CommandLine -match $profilePattern }"
    assert source.count(exact_profile_match) >= 2
    assert "[regex]::Escape($target)" in source
    assert "(?=\\\\s|$)" in source
    assert "-like ('*'+$target+'*')" not in source
    assert "Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue" in source
    assert "maxRetries: 60" in source
    assert "retryDelay: 250" in source
    assert "prior Skynet-owned Chrome did not stop cleanly" in source
    assert "owned profile cleanup did not converge" in source


def test_attach_profile_match_has_argument_boundary_not_substring_boundary():
    source = _source()
    pattern_line = next(line for line in source.splitlines() if "$profilePattern=" in line)
    assert "--user-data-dir(?:=|\\\\s+)" in pattern_line
    assert "[regex]::Escape($target)" in pattern_line
    assert "(?=\\\\s|$)" in pattern_line
    assert "ActiveOther" not in pattern_line


def test_attach_reset_does_not_use_broad_or_quote_sensitive_chrome_kill():
    source = _source()
    assert "taskkill /im chrome.exe" not in source.casefold()
    assert "*--user-data-dir=${escaped}*" not in source
    assert "const stopped = childProcess.spawnSync(" in source
    assert "if (stopped.error || stopped.status !== 0)" in source


def test_attach_stop_is_verified_before_profile_recreation():
    source = _source()
    stop_check = source.index("if (stopped.error || stopped.status !== 0)")
    remove = source.index("fs.rmSync(profile", stop_check)
    recreate = source.index("fs.mkdirSync(profile", remove)
    assert stop_check < remove < recreate


def test_silent_abort_reports_failure_without_waiting_for_a_click():
    source = (ROOT / 'desktop/nsis/installer.nsh').read_text()
    abort = source.split('!macro SkynetAbortInstall MESSAGE', 1)[1].split('!macroend', 1)[0]
    assert 'MessageBox MB_ICONSTOP|MB_OK "${MESSAGE}" /SD IDOK' in abort
    assert 'SetErrorLevel 2' in abort and 'Abort' in abort


def test_pipe_smoke_requires_version_even_on_clean_early_exit(tmp_path):
    import os
    import subprocess
    import shutil

    node = shutil.which("node")
    assert node
    script = r"""
const cp = require('node:child_process');
const {EventEmitter} = require('node:events');
const {PassThrough} = require('node:stream');
const path = require('node:path');
const api = require(process.argv[1]);
cp.spawn = () => {
    const child = new EventEmitter();
    child.exitCode = null;
    child.stdio = [null,null,null,new PassThrough(), new PassThrough()];
    process.nextTick(() => {
        if (process.argv[2] === 'answer') {
            child.stdio[4].write(Buffer.from('{"id":1,"result":{"product":"Chrome/123"}}\0'));
        }
        child.exitCode = 0;
        child.emit('exit', 0);
    });
    return child;
};
api.runPipeConnector(['--cdp-pipe-smoke','--chrome',process.execPath,
    '--profile',path.join(api.pipeProfileRoot(),'probe')]).then(code => { process.exitCode = code; });
"""
    for case in ('answer', 'missing'):
        child = subprocess.run([node, '-e', script, str(CONNECTOR), case],
                               env={**os.environ, 'LOCALAPPDATA': str(tmp_path)},
                               timeout=25, capture_output=True, text=True)
        assert child.returncode == (0 if case == 'answer' else 3), child
        assert ('Chrome/123' in child.stdout) == (case == 'answer')
        assert not (tmp_path / 'Skynet' / 'ChromePipe' / 'probe').exists()

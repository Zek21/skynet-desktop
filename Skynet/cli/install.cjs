#!/usr/bin/env node
// Postinstall for @zek21/skynet-cli. Desktop CDP transport lives in the
// separately reviewed tools/chrome_bridge/cdp_pipe.cjs artifact.

'use strict';

const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

let PKG = { version: 'unknown' };
try { PKG = require('./package.json'); } catch (_) { /* standalone installer copy */ }

const PILLOW_VERSION = '12.3.0';
const PRESENT = 'present', ABSENT = 'absent', UNKNOWN = 'unknown';
const CDP_PORTS = [9226, 9222, 9333];

function loadRepoConfig() {
    try {
        const value = JSON.parse(fs.readFileSync(path.join(__dirname, 'repo-config.json'), 'utf8'));
        return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    } catch (_) {
        return {};
    }
}

const CONFIG = loadRepoConfig();

function warn(msg) {
    process.stderr.write(`[@zek21/skynet-cli postinstall] ${msg}\n`);
}

function ok(msg) {
    process.stdout.write(`[@zek21/skynet-cli postinstall] ${msg}\n`);
}

function repoRoot() {
    if (process.env.SKYNET_REPO_ROOT && fs.existsSync(process.env.SKYNET_REPO_ROOT)) {
        return process.env.SKYNET_REPO_ROOT;
    }
    if (CONFIG.repoRoot && fs.existsSync(CONFIG.repoRoot)) return CONFIG.repoRoot;
    let dir = path.resolve(__dirname, '..');
    for (let i = 0; i < 6; i++) {
        if (fs.existsSync(path.join(dir, 'Skynet')) && fs.existsSync(path.join(dir, 'tools'))) {
            return dir;
        }
        const parent = path.dirname(dir);
        if (parent === dir) break;
        dir = parent;
    }
    return null;
}

function checkRepo() {
    const root = repoRoot();
    if (!root) {
        ok('private repository runtime: not configured (bundled commands are ready)');
        return false;
    }
    const replEntry = CONFIG.replEntry || 'tools/skynet_repl.py';
    const repl = path.join(root, replEntry);
    if (!fs.existsSync(repl)) {
        warn(`REPL entry missing: ${repl} — install may be partial.`);
        return false;
    }
    ok(`repo root: ${root}`);
    ok(`repl entry: ${replEntry}`);
    return true;
}

function checkPython(run = childProcess.spawnSync, platform = process.platform) {
    const candidates = platform === 'win32' ? ['python', 'python3', 'py'] : ['python3', 'python'];
    for (const candidate of candidates) {
        const result = run(candidate, ['--version'], { encoding: 'utf8' });
        if (result && result.status === 0) {
            const version = (result.stdout || result.stderr || '').trim();
            ok(`python: ${candidate} → ${version}`);
            return candidate;
        }
    }
    warn('python 3.10+ not found. Bundled commands need Python on PATH or SKYNET_PYTHON.');
    return null;
}

function pingBus() {
    const http = require('node:http');
    const url = CONFIG.busUrl || 'http://localhost:8420';
    return new Promise((resolve) => {
        try {
            const req = http.get(url + '/health', { timeout: 1500 }, (res) => {
                res.resume();
                resolve(res.statusCode === 200);
            });
            req.on('error', () => resolve(false));
            req.on('timeout', () => { req.destroy(); resolve(false); });
        } catch (_) {
            resolve(false);
        }
    });
}

function probePort(port, timeoutMs = 1200) {
    return new Promise((resolve) => {
        const net = require('node:net');
        const socket = new net.Socket();
        let done = false;
        const finish = (value) => {
            if (!done) { done = true; socket.destroy(); resolve(value); }
        };
        socket.setTimeout(timeoutMs);
        socket.once('connect', () => finish(true));
        socket.once('timeout', () => finish(null));
        socket.once('error', (error) => finish(error && error.code === 'ECONNREFUSED' ? false : null));
        try { socket.connect(port, '127.0.0.1'); } catch (_) { finish(null); }
    });
}

function isCdpEndpoint(port, timeoutMs = 1200) {
    return new Promise((resolve) => {
        const http = require('node:http');
        const req = http.get(
            { host: '127.0.0.1', port, path: '/json/version', timeout: timeoutMs },
            (res) => {
                let body = '';
                res.on('data', (chunk) => { if (body.length < 4096) body += chunk; });
                res.on('end', () => resolve(
                    body.includes('webSocketDebuggerUrl') || body.includes('Protocol-Version')));
            },
        );
        req.on('timeout', () => { req.destroy(); resolve(null); });
        req.on('error', () => resolve(null));
    });
}

async function checkCdp() {
    let indeterminate = false;
    for (const port of CDP_PORTS) {
        const reached = await probePort(port);
        if (reached === null) { indeterminate = true; continue; }
        if (reached === true) {
            const spoke = await isCdpEndpoint(port);
            if (spoke === true) {
                return { state: PRESENT, evidence: `127.0.0.1:${port} answered /json/version` };
            }
            if (spoke === null) indeterminate = true;
        }
    }
    if (indeterminate) {
        return { state: UNKNOWN, evidence: 'a candidate port neither refused nor identified itself as DevTools' };
    }
    return { state: ABSENT, evidence: 'every candidate debug port refused' };
}

function checkVision(pythonExe, run = childProcess.spawnSync) {
    const code = "import PIL,PIL.Image,io,base64;b=base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==');im=PIL.Image.open(io.BytesIO(b));im.load();print(PIL.__version__,im.size[0],im.size[1])";
    const result = run(pythonExe || 'python', ['-c', code], {
        encoding: 'utf8', timeout: 30000,
    });
    const output = ((result && result.stdout) || '').trim();
    if (result && result.status === 0 && output === `${PILLOW_VERSION} 1 1`) {
        return { state: PRESENT, evidence: `decoded a 1x1 PNG: ${output}` };
    }
    if (result && result.status === 0 && output.endsWith(' 1 1')) {
        return { state: ABSENT, evidence: `Pillow version mismatch: ${output.split(/\s+/)[0] || 'unknown'}` };
    }
    if (((result && result.stderr) || '').includes('ModuleNotFoundError')) {
        return { state: ABSENT, evidence: 'Pillow not importable' };
    }
    return { state: UNKNOWN, evidence: 'image decode probe did not complete' };
}

function provisionVision(pythonExe, run = childProcess.spawnSync) {
    const before = checkVision(pythonExe, run);
    if (before.state !== ABSENT) return { ...before, provisioned: false };
    const install = run(
        pythonExe,
        ['-m', 'pip', 'install', '--disable-pip-version-check', '--no-input',
            '--only-binary=:all:', '--user', `Pillow==${PILLOW_VERSION}`],
        { encoding: 'utf8', timeout: 300000 },
    );
    if (!install || install.status !== 0) {
        return { state: ABSENT, evidence: `Pillow ${PILLOW_VERSION} provisioning failed`, provisioned: false };
    }
    const after = checkVision(pythonExe, run);
    return { ...after, provisioned: after.state === PRESENT };
}

async function checkCapabilities(pythonExe, options = {}) {
    const provision = options.provision === true;
    const run = options.run || childProcess.spawnSync;
    const vision = pythonExe
        ? (provision ? provisionVision(pythonExe, run) : checkVision(pythonExe, run))
        : { state: UNKNOWN, evidence: 'python unavailable; vision not probed', provisioned: false };
    const caps = { cdp: await checkCdp(), vision };
    for (const [name, result] of Object.entries(caps)) {
        if (result.state === PRESENT) ok(`${name}: ${result.evidence}`);
        else if (result.state === ABSENT) warn(`${name}: ABSENT — ${result.evidence}`);
        else warn(`${name}: UNKNOWN — ${result.evidence} (not the same as absent)`);
    }
    return caps;
}

async function main() {
    ok(`@zek21/skynet-cli v${PKG.version} — postinstall`);
    const repoOk = checkRepo();
    const pythonExe = checkPython();
    if (repoOk) {
        const busUrl = CONFIG.busUrl || 'http://localhost:8420';
        const busOk = await pingBus();
        ok(`bus (${busUrl}): ${busOk ? 'alive' : 'not running (will spin up lazily)'}`);
    }
    // Do not change a stranger's Python packages during a public npm install.
    // Preserve historical provisioning only inside a configured Skynet checkout.
    await checkCapabilities(pythonExe, { provision: repoOk });
    if (pythonExe) ok('installed. Try `skynet auth-status --json` or `skynet --help`.');
    else warn('installed; informational flags work, but Python-backed commands are unavailable.');
}

module.exports = {
    ABSENT, CDP_PORTS, PILLOW_VERSION, PRESENT, UNKNOWN,
    checkCapabilities, checkCdp, checkPython, checkRepo, checkVision,
    loadRepoConfig, main, probePort, provisionVision, repoRoot,
};

if (require.main === module) {
    main().catch((error) => {
        warn(`postinstall error: ${error.message}`);
        process.exitCode = 0; // npm postinstall remains non-fatal; Desktop NSIS is strict.
    });
}

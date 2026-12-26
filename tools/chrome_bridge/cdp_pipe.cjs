#!/usr/bin/env node
// Skynet Desktop's reviewed CDP transport connector.
//
// This file deliberately contains no npm lifecycle or package-provisioning
// behavior.  Electron runs it under ELECTRON_RUN_AS_NODE for exactly two jobs:
// launch a Port-0 explicit-attach Chrome, or own Chrome's inherited CDP pipes.

'use strict';

const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function optionValue(argv, name) {
    const index = argv.indexOf(name);
    return index >= 0 && index + 1 < argv.length ? argv[index + 1] : '';
}

function pipeProfileRoot() {
    const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.resolve(local, 'Skynet', 'ChromePipe');
}

function attachProfileRoot() {
    const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.resolve(local, 'Skynet', 'ChromeAttach');
}

function containedPipeProfile(candidate) {
    const root = pipeProfileRoot();
    const resolved = path.resolve(candidate);
    return resolved === root || resolved.startsWith(root + path.sep);
}

function containedAttachProfile(candidate) {
    const root = attachProfileRoot();
    const resolved = path.resolve(candidate);
    return resolved === root || resolved.startsWith(root + path.sep);
}

function probeCdpHttp(port) {
    const http = require('node:http');
    return new Promise((resolve) => {
        const req = http.get(
            { host: '127.0.0.1', port, path: '/json/version', timeout: 2000 },
            (res) => {
                let body = '';
                res.on('data', (chunk) => { if (body.length < 8192) body += chunk; });
                res.on('end', () => {
                    try {
                        const parsed = JSON.parse(body);
                        resolve(Boolean(parsed.webSocketDebuggerUrl && parsed['Protocol-Version']));
                    } catch (_) { resolve(false); }
                });
            },
        );
        req.on('error', () => resolve(false));
        req.on('timeout', () => { req.destroy(); resolve(false); });
    });
}

async function runAttachLauncher(argv = process.argv.slice(2)) {
    const chrome = optionValue(argv, '--chrome');
    const profile = optionValue(argv, '--profile');
    if (!chrome || !fs.existsSync(chrome)) {
        process.stderr.write('attach launcher: Chrome executable is missing\n');
        return 2;
    }
    if (!profile || !containedAttachProfile(profile)) {
        process.stderr.write('attach launcher: profile must remain inside LOCALAPPDATA\\Skynet\\ChromeAttach\n');
        return 2;
    }
    // Stop only an earlier browser that owns this exact Skynet profile. The
    // signed-in default Chrome profile is never selected or terminated.
    //
    // Chrome child command lines quote --user-data-dir differently from the
    // root process, so matching the literal "--user-data-dir=<path>" form can
    // miss children.  Converge on the exact owned profile path instead, then
    // wait for Windows to release the profile before recreating it.  Without
    // this bounded convergence, the next launch can crash with EPERM in rmSync.
    const escaped = profile.replace(/'/g, "''");
    const stopScript =
        `$target='${escaped}'; ` +
        // Match an exact --user-data-dir argument, with or without quoting. A bare
        // substring match lets ...\Active also select ...\ActiveOther.
        `$profilePattern='(?i)(?:^|\\s)"?--user-data-dir(?:=|\\s+)"?'+[regex]::Escape($target)+'"?(?=\\s|$)'; ` +
        `$deadline=(Get-Date).AddSeconds(15); do { ` +
        `$owned=@(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | ` +
        `Where-Object { $_.CommandLine -match $profilePattern }); ` +
        `foreach($process in $owned){ Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue }; ` +
        `if($owned.Count -eq 0){ break }; Start-Sleep -Milliseconds 250 ` +
        `} while((Get-Date) -lt $deadline); ` +
        `$remaining=@(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | ` +
        `Where-Object { $_.CommandLine -match $profilePattern }); ` +
        `if($remaining.Count -gt 0){ exit 2 }; exit 0`;
    const stopped = childProcess.spawnSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', stopScript],
        { encoding: 'utf8', timeout: 20000, windowsHide: true },
    );
    if (stopped.error || stopped.status !== 0) {
        process.stderr.write('attach launcher: prior Skynet-owned Chrome did not stop cleanly\n');
        return 4;
    }
    try {
        fs.rmSync(profile, {
            recursive: true,
            force: true,
            maxRetries: 60,
            retryDelay: 250,
        });
    } catch (error) {
        process.stderr.write(`attach launcher: owned profile cleanup failed: ${error.code || error.message}\n`);
        return 4;
    }
    if (fs.existsSync(profile)) {
        process.stderr.write('attach launcher: owned profile cleanup did not converge\n');
        return 4;
    }
    fs.mkdirSync(profile, { recursive: true });
    const child = childProcess.spawn(chrome, [
        '--remote-debugging-port=0', '--remote-allow-origins=*',
        `--user-data-dir=${profile}`, '--no-first-run',
        '--no-default-browser-check', 'about:blank',
    ], { detached: true, stdio: 'ignore', windowsHide: false });
    child.unref();
    const activePort = path.join(profile, 'DevToolsActivePort');
    const deadline = Date.now() + 30000;
    while (Date.now() < deadline) {
        try {
            const lines = fs.readFileSync(activePort, 'utf8').split(/\r?\n/).filter(Boolean);
            const port = Number(lines[0]);
            const tokenPresent = Boolean(lines[1] && lines[1].startsWith('/devtools/browser/'));
            if (Number.isInteger(port) && port > 0 && tokenPresent && await probeCdpHttp(port)) {
                process.stdout.write(JSON.stringify({
                    ok: true,
                    transport: 'tcp_attach',
                    port,
                    profile,
                    tokenPresent: true,
                    residualRisk: 'same_user_devtoolsactiveport_polling',
                }) + '\n');
                return 0;
            }
        } catch (_) { /* Chrome has not published the endpoint yet */ }
        await new Promise((resolve) => setTimeout(resolve, 250));
    }
    process.stderr.write('attach launcher: DevToolsActivePort endpoint timed out\n');
    return 3;
}

function runPipeConnector(argv = process.argv.slice(2)) {
    const smoke = argv.includes('--cdp-pipe-smoke');
    const chrome = optionValue(argv, '--chrome');
    const profile = optionValue(argv, '--profile');
    if (!chrome || !fs.existsSync(chrome)) {
        process.stderr.write('pipe connector: Chrome executable is missing\n');
        return Promise.resolve(2);
    }
    if (!profile || !containedPipeProfile(profile)) {
        process.stderr.write('pipe connector: profile must remain inside LOCALAPPDATA\\Skynet\\ChromePipe\n');
        return Promise.resolve(2);
    }
    fs.rmSync(profile, { recursive: true, force: true });
    fs.mkdirSync(profile, { recursive: true });
    const chromeArgs = [
        '--remote-debugging-pipe', `--user-data-dir=${profile}`,
        '--no-first-run', '--no-default-browser-check',
    ];
    if (smoke) chromeArgs.push('--headless=new', 'about:blank');
    const child = childProcess.spawn(chrome, chromeArgs, {
        stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'],
        windowsHide: smoke,
    });
    return new Promise((resolve) => {
        let settled = false;
        let versionSeen = false;
        let buffer = Buffer.alloc(0);
        const finish = (code) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            (async () => {
                if (child.exitCode === null) {
                    await new Promise((exited) => {
                        const deadline = setTimeout(exited, 3000);
                        child.once('exit', () => { clearTimeout(deadline); exited(); });
                        try { child.kill(); } catch (_) { clearTimeout(deadline); exited(); }
                    });
                }
                // Windows may hold Chromium profile files briefly after Browser.close.
                // Retry only this contained Skynet-owned profile; never touch another profile.
                for (let attempt = 0; attempt < 100 && fs.existsSync(profile); attempt++) {
                    try { fs.rmSync(profile, { recursive: true, force: true }); } catch (_) { /* retry */ }
                    if (fs.existsSync(profile)) {
                        await new Promise((pause) => setTimeout(pause, 100));
                    }
                }
                resolve(fs.existsSync(profile) ? 4 : code);
            })();
        };
        const send = (payload) => child.stdio[3].write(Buffer.from(JSON.stringify(payload) + '\0'));
        const timer = setTimeout(() => {
            process.stderr.write('pipe connector: Browser.getVersion timed out\n');
            finish(3);
        }, smoke ? 90000 : 24 * 60 * 60 * 1000);

        child.once('error', (error) => {
            process.stderr.write(`pipe connector: ${error.message}\n`);
            finish(3);
        });
        child.stdio[4].on('data', (chunk) => {
            buffer = Buffer.concat([buffer, chunk]);
            let marker;
            while ((marker = buffer.indexOf(0)) >= 0) {
                const raw = buffer.subarray(0, marker).toString('utf8');
                buffer = buffer.subarray(marker + 1);
                if (!raw) continue;
                if (!smoke) {
                    process.stdout.write(raw + '\n');
                    continue;
                }
                let message;
                try { message = JSON.parse(raw); } catch (_) { continue; }
                if (message.id === 1 && message.result && message.result.product) {
                    versionSeen = true;
                    process.stdout.write(JSON.stringify({
                        ok: true,
                        transport: 'pipe',
                        product: message.result.product,
                        protocolVersion: message.result.protocolVersion || '',
                    }) + '\n');
                    send({ id: 2, method: 'Browser.close' });
                    setTimeout(() => finish(0), 100);
                }
            }
        });
        if (smoke) {
            send({ id: 1, method: 'Browser.getVersion' });
        } else {
            process.stdin.setEncoding('utf8');
            let stdinBuffer = '';
            process.stdin.on('data', (chunk) => {
                stdinBuffer += chunk;
                const lines = stdinBuffer.split(/\r?\n/);
                stdinBuffer = lines.pop() || '';
                for (const line of lines) if (line.trim()) child.stdio[3].write(line.trim() + '\0');
            });
            process.stdin.on('end', () => finish(0));
        }
        child.once('exit', (code) => { if (!settled) finish(code === 0 && (!smoke || versionSeen) ? 0 : 3); });
    });
}

module.exports = {
    attachProfileRoot,
    containedAttachProfile,
    containedPipeProfile,
    optionValue,
    pipeProfileRoot,
    probeCdpHttp,
    runAttachLauncher,
    runPipeConnector,
};

if (require.main === module) {
    if (process.argv.includes('--cdp-attach-launch')) {
        runAttachLauncher().then((code) => { process.exitCode = code; });
    } else if (process.argv.includes('--cdp-pipe') || process.argv.includes('--cdp-pipe-smoke')) {
        runPipeConnector().then((code) => { process.exitCode = code; });
    } else {
        process.stderr.write('connector: choose --cdp-attach-launch, --cdp-pipe, or --cdp-pipe-smoke\n');
        process.exitCode = 2;
    }
}

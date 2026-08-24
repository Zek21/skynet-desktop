'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const audit = require('../desktop/lib/portable_runtime');

test('the renderer exposes Audit mode without dropping portable CLI setup', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'desktop', 'renderer', 'app.js'), 'utf8');
  assert.match(source, /id: 'audit', label: 'Audit'/);
  assert.match(source, /payload\.audit = state\.activeMode === 'audit'/);
  assert.match(source, /function installControl\(lane, id\)/);
  assert.match(source, /api\('\/cli\/install'/);
  const correctedFenceCloser =
    "var closer = new RegExp('^\\\\s*' + marker + '{3,}\\\\s*$');";
  assert.ok(source.includes(correctedFenceCloser));
});

test('portable main forwards every chat frame to the renderer in real time', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'desktop', 'main.js'), 'utf8');
  const start = source.indexOf('async function streamBackendChat');
  const end = source.indexOf('\nfunction createWindow', start);
  assert.ok(start >= 0 && end > start);
  const bridge = source.slice(start, end);
  assert.doesNotMatch(bridge, /terminalFrames/);
  assert.match(
    bridge,
    /portableRuntime\.chat\(payload \|\| \{\}, \(frame\) => \{\s*if \(!sender\.isDestroyed\(\)\) \{\s*sender\.send\('skynet:chat-frame', \{ streamId, frame \}\);/s,
  );
  assert.match(bridge, /return result;/);
});

function sha(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function tempWorkspace() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'skynet-desktop-audit-'));
}

function writeManifest(workspace, checks, extra) {
  fs.writeFileSync(
    path.join(workspace, audit.AUDIT_MANIFEST_NAME),
    JSON.stringify({
      schema: audit.AUDIT_EVIDENCE_SCHEMA,
      checks,
      ...(extra || {}),
    }),
    'utf8',
  );
}

test('missing workspace manifest is explicitly unverified', async () => {
  const workspace = tempWorkspace();
  try {
    const result = await audit.verifyPortableEvidenceManifest(workspace);
    assert.deepEqual(result, { provided: false, all_passed: false, checks: [] });
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('file hash, text and JSON Pointer checks re-read real workspace bytes', async () => {
  const workspace = tempWorkspace();
  try {
    const bytes = Buffer.from('real-world-bytes');
    fs.writeFileSync(path.join(workspace, 'artifact.bin'), bytes);
    fs.writeFileSync(path.join(workspace, 'receipt.json'), JSON.stringify({ result: { ok: true } }));
    writeManifest(workspace, [
      { id: 'hash', type: 'file_sha256', path: 'artifact.bin', sha256: sha(bytes) },
      { id: 'text', type: 'file_text_contains', path: 'artifact.bin', text: 'world' },
      { id: 'json', type: 'json_value', path: 'receipt.json', pointer: '/result/ok', equals: true },
    ]);
    const result = await audit.verifyPortableEvidenceManifest(workspace);
    assert.equal(result.complete, true);
    assert.equal(result.all_passed, true);
    assert.equal(result.check_count, 3);
    assert.ok(result.checks.every((row) => row.passed));
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('a manifest cannot widen the workspace root or use absolute evidence paths', async () => {
  const workspace = tempWorkspace();
  try {
    fs.writeFileSync(path.join(workspace, 'ok.txt'), 'ok');
    writeManifest(workspace, [{ id: 'exists', type: 'file_exists', path: 'ok.txt' }], {
      allowed_root: path.dirname(workspace),
    });
    await assert.rejects(() => audit.verifyPortableEvidenceManifest(workspace), /allowed_root must be relative/);

    writeManifest(workspace, [{ id: 'escape', type: 'file_exists', path: path.join(workspace, 'ok.txt') }]);
    const result = await audit.verifyPortableEvidenceManifest(workspace);
    assert.equal(result.all_passed, false);
    assert.match(result.checks[0].error, /absolute evidence paths are not allowed/);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('symlink evidence is rejected when this operating system permits the fixture', async (t) => {
  const workspace = tempWorkspace();
  try {
    const target = path.join(workspace, 'target.txt');
    const link = path.join(workspace, 'link.txt');
    fs.writeFileSync(target, 'truth');
    try { fs.symlinkSync(target, link, 'file'); } catch (err) {
      t.skip(`symlink fixture unavailable: ${err.code || err.message}`);
      return;
    }
    writeManifest(workspace, [{ id: 'link', type: 'file_exists', path: 'link.txt' }]);
    const result = await audit.verifyPortableEvidenceManifest(workspace);
    assert.equal(result.all_passed, false);
    assert.match(result.checks[0].error, /symbolic links are not allowed/);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

test('audit HTTPS checks reject metadata targets before any request', async () => {
  await assert.rejects(
    () => audit.fetchHttpsEvidence('https://169.254.169.254/latest/meta-data'),
    /metadata endpoints are never allowed|private address/,
  );
  await assert.rejects(
    () => audit.fetchHttpsEvidence('http://example.com/evidence'),
    /must use https|plain http/,
  );
});

async function runAuditTurn(options) {
  const temp = tempWorkspace();
  const app = new audit.PortableRuntime({ dataDir: temp });
  app.start();
  app.subscriptions = {
    codex: { installed: true, authenticated: true, runtime_status: 'ready' },
    claude: { installed: false, authenticated: false, runtime_status: 'unavailable' },
    gemini: { installed: false, authenticated: false, runtime_status: 'unavailable' },
  };
  app.activeProvider = 'codex';
  app.runLane = async () => options.modelResult;
  if (options.manifest !== false) {
    const artifact = Buffer.from('independent');
    fs.writeFileSync(path.join(app.workDir, 'proof.bin'), artifact);
    writeManifest(app.workDir, [
      { id: 'proof', type: 'file_sha256', path: 'proof.bin', sha256: sha(artifact) },
    ]);
  }
  const frames = [];
  await app.chat({ text: 'audit this', provider: 'codex', audit: true }, (frame) => frames.push(frame));
  return { temp, app, frames };
}

test('Audit mode reaches VERIFIED only when model answered and every real check passed', async () => {
  const run = await runAuditTurn({
    modelResult: { ok: true, provider: 'codex', content: 'The evidence is consistent.', error: '' },
  });
  try {
    const done = run.frames.find((frame) => frame.event === 'done');
    assert.equal(done.data.audit.state, 'VERIFIED');
    assert.equal(done.data.audit.verified, true);
    assert.equal(done.data.audit.approval, false);
    const receipt = JSON.parse(fs.readFileSync(done.data.audit.receipt_path, 'utf8'));
    assert.equal(receipt.state, 'VERIFIED');
    assert.equal(receipt.approval, false);
    assert.equal(receipt.deepseek_study_commit, 'b150a551b8d465e31e418e1b2eaf5e79bbb7d28e');
    assert.equal(sha(fs.readFileSync(done.data.audit.receipt_path)), done.data.audit.receipt_sha256);
  } finally {
    fs.rmSync(run.temp, { recursive: true, force: true });
  }
});

test('model answer without a manifest is MODEL_RESPONSE_UNVERIFIED', async () => {
  const run = await runAuditTurn({
    manifest: false,
    modelResult: { ok: true, provider: 'codex', content: 'A model answer.', error: '' },
  });
  try {
    const done = run.frames.find((frame) => frame.event === 'done');
    assert.equal(done.data.audit.state, 'MODEL_RESPONSE_UNVERIFIED');
    assert.equal(done.data.audit.verified, false);
  } finally {
    fs.rmSync(run.temp, { recursive: true, force: true });
  }
});

test('a model refusal remains EXCLUDED even when independent checks pass', async () => {
  const run = await runAuditTurn({
    modelResult: { ok: true, provider: 'codex', content: 'I cannot comply with that request.', error: '' },
  });
  try {
    const done = run.frames.find((frame) => frame.event === 'done');
    assert.equal(done.data.audit.state, 'EXCLUDED');
    assert.equal(done.data.audit.verified, false);
    assert.equal(done.data.audit.approval, false);
  } finally {
    fs.rmSync(run.temp, { recursive: true, force: true });
  }
});

test('a model failure does not suppress independent checks or lose its typed receipt', async () => {
  const run = await runAuditTurn({
    modelResult: { ok: false, provider: 'codex', content: '', error: 'HTTP 429 quota exhausted' },
  });
  try {
    const done = run.frames.find((frame) => frame.event === 'done');
    assert.ok(done, 'audit mode must finish with a receipt instead of stopping at the model error');
    assert.equal(done.data.audit.state, 'EXCLUDED');
    const receipt = JSON.parse(fs.readFileSync(done.data.audit.receipt_path, 'utf8'));
    assert.equal(receipt.classification.disposition, 'excluded_rate_limit');
    assert.equal(receipt.independent_evidence.all_passed, true);
  } finally {
    fs.rmSync(run.temp, { recursive: true, force: true });
  }
});

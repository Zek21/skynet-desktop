import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(here, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(desktopRoot, 'package.json'), 'utf8'));
const release = pkg.skynetRelease || {};
const build = pkg.build || {};
const win = build.win || {};
const scripts = pkg.scripts || {};
const releaseDocPath = path.join(desktopRoot, 'RELEASE.md');
const addendumPath = path.join(desktopRoot, 'SPEC_ADDENDUM.md');
const releaseDoc = fs.existsSync(releaseDocPath) ? fs.readFileSync(releaseDocPath, 'utf8') : '';
const addendum = fs.existsSync(addendumPath) ? fs.readFileSync(addendumPath, 'utf8') : '';

const checks = {
  distribution_mode_unsigned: release.distributionMode === 'unsigned',
  force_code_signing_disabled: build.forceCodeSigning === false,
  executable_signing_disabled: win.signExecutable === false,
  signed_release_verification_script_absent: !Object.prototype.hasOwnProperty.call(scripts, 'verify:signed-ready'),
  signed_release_build_script_absent: !Object.prototype.hasOwnProperty.call(scripts, 'build:signed-installer'),
  release_disclosure_present:
    releaseDoc.includes('distributed as an **unsigned Windows NSIS installer**') &&
    releaseDoc.includes('Authenticode status `NotSigned`'),
  spec_truth_guard_present:
    addendum.includes('not Authenticode-signed and must not be described as signed') &&
    addendum.includes('unsigned release supersession (2026-09-22)'),
};
const ok = Object.values(checks).every(Boolean);
const result = {
  schema: 'skynet.desktop.unsigned_release_preflight/1',
  ok,
  checks,
  distributionMode: release.distributionMode ?? null,
  forceCodeSigning: build.forceCodeSigning ?? null,
  signExecutable: win.signExecutable ?? null,
  rule: 'Current Skynet Desktop release mode is explicitly unsigned; signing identity is neither required nor accepted as implicit release proof.',
};
console.log(JSON.stringify(result, null, 2));
if (!ok) {
  console.error('UNSIGNED_RELEASE_BLOCKED: release configuration or disclosure drifted from the canonical unsigned policy.');
  process.exit(2);
}

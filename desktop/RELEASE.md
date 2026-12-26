# Skynet Desktop Windows Release Policy

## Canonical distribution mode

Skynet Desktop is distributed as an **unsigned Windows NSIS installer**. Signing is never a mandatory acceptance dependency: the canonical release must remain releasable and complete without a certificate, PFX/CSC secret, certificate-store identity, or Azure Trusted Signing account.

The installer and packaged `Skynet Desktop.exe` MUST report Windows Authenticode status `NotSigned` with no signer or timestamp identity. They MUST NOT be described as signed, trusted-publisher verified, Authenticode-verified, or certificate-backed.

Windows SmartScreen or reputation warnings can therefore appear on first download or launch. That is an expected property of this distribution mode, not evidence of a code-signing certificate.

## Canonical release path

From `desktop/`:

```powershell
npm run pack
```

The release path is:

1. `verify:unsigned-ready` - fail closed unless `skynetRelease.distributionMode=unsigned`, `build.forceCodeSigning=false`, `build.win.signExecutable=false`, and this unsigned-release disclosure is present.
2. `build:installer` - build the content-stamped NSIS installer from the current source.
3. `verify:release` is the public canonical promotion gate. It delegates to `tools/skynet_desktop_release_triple_gate.py`, which executes the full end-to-end audit three consecutive times against the same installer bytes and performs an independent post-pass Authenticode/hash/CLI/residue readback after every run. The triple gate alone sets `SKYNET_DESKTOP_RELEASE_INNER_PASS=1` for each private inner audit. `npm run pack` ends in `verify:release`, so a single successful inner audit cannot promote a release.

A code-signing identity, PFX/CSC secret, certificate-store identity, or Azure Trusted Signing account is **not** a prerequisite for this release mode.

## Integrity and proof

Unsigned does not mean unverified. Release identity is established by:

- the content-derived build ID and source digest;
- SHA-256 hashes of the installer, packaged application, and app.asar;
- the source-bound installer allowlist and its committed Rule 1 approval receipt;
- package-lock and pinned Electron/electron-builder identity;
- installer payload binding and complete-tree checks;
- an empirical install, application launch, capability, cleanup, and uninstall audit;
- Windows Search proof that `Skynet` launches the Electron app, while the `skynet` terminal command remains the CLI.

Radio scans, service heartbeats, advisor chatter, or a build command returning zero are activity signals only. None of them alone proves a releasable installer.

The permanent backend policy is `data/skynet_desktop_release_verification_policy.json`, enforced by `tools/skynet_desktop_release_triple_gate.py`. The minimum is three successful full passes; any pass failure or cross-pass identity drift fails closed and resets release promotion credit. Each run emits a durable aggregate receipt under `data/runs/AR-20260922-SKYNET-DESKTOP-UNSIGNED-RELEASE/`.

## Windows Search versus CLI

The Start Menu alias `Skynet.lnk` must target `Skynet Desktop.exe`. Maintenance launchers remain namespaced under `Skynet Tools`. The terminal command `skynet` remains the CLI and must not be used as Windows Search proof for the desktop app.

`verify:release` checks this on the real install. While the app is installed, the gate requires three things. First, the alias must sit at the Start Menu Programs root and target the installed Electron executable with no arguments. Second, the Windows Search entry (the `shell:AppsFolder` item, which Windows dedupes into a single `Skynet Desktop` entry) must resolve to that same executable. Third, the `skynet` command must not resolve into the install: not by PATH lookup, not by an App Paths entry, and not by a PATH entry pointing into the install directory. After uninstall, the uninstaller itself must have removed the alias and the Search entry. A pre-existing `Skynet.lnk` stops the audit before anything is installed, because the audit would otherwise overwrite that shortcut and then delete it.

## Optional signed artifacts

The repository may retain signing implementation or tests as an optional additive capability. A signed artifact may be produced only when explicitly requested and a legitimate identity is already available, but signing must never become a prerequisite, blocker, or completion gate for the canonical Windows release. The unsigned release path and its full integrity/install/launch verification remain valid regardless of signing availability.

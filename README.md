# Skynet Desktop

**A native Windows desktop app for AI coding agents — one window for Claude, Codex and Gemini, using the CLI subscriptions already signed in on your machine.**

[![Download](https://img.shields.io/badge/Download-Windows%20x64-2ea44f?style=for-the-badge)](https://github.com/Zek21/skynet-desktop/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d6?style=for-the-badge&logo=windows)](https://github.com/Zek21/skynet-desktop/releases/latest)

Skynet Desktop puts the `claude`, `codex`, and `agy` command-line agents behind one native interface. It uses their existing account sessions; Skynet Desktop adds no API-key form, telemetry service, or hosted backend.

## Download

**[Download Skynet-Desktop-Setup-0.1.6-x64.exe](https://github.com/Zek21/skynet-desktop/releases/latest)** — Windows 10/11, 64-bit, 99,753,851 bytes (about 95 MB).

The installer is per-user and requires no administrator rights. It installs to `%LOCALAPPDATA%\Programs\Skynet Desktop`.

### Windows SmartScreen

Version 0.1.6 is unsigned. Windows may display an unknown publisher or SmartScreen warning. Check the SHA-256 before running the installer.

Verify the downloaded bytes before running:

```powershell
Get-FileHash -Algorithm SHA256 .\Skynet-Desktop-Setup-0.1.6-x64.exe
```

Expected SHA-256

```text
2774857425364baedde46d21d718003d1f7026881cff7ca83b1e3e565bf3fb35
```

If the hash differs, do not run the file. If unsigned software is outside your risk tolerance, build from the published source instead.

## Changes in 0.1.6

Silent installation returns an error code if a capability check fails. The Chrome check requires a version response over the inherited pipes. Uninstallation checks both temporary browser profiles and retries cleanup when Windows still holds files.

## Features

- **Portable first run.** The app discovers actual local CLI/provider availability instead of depending on a developer machine manifest.
- **Clear provider states.** The home screen explains what the product is, which providers it can use, and which lanes are ready, unavailable, or need sign-in.
- **No QA-session clutter.** First-run views omit empty and test-only leftovers.
- **Version without build noise.** The normal titlebar shows `0.1.6`; the content-derived build identity remains available in hover/About diagnostics.
- **Persistent conversations.** Sessions survive app restarts and stream real terminal output into the UI.
- **Audit mode.** Inspect orchestration activity and real lane state without fabricated ambient activity.
- **CLI provisioning.** Detects common npm and vendor-install locations and offers bounded installation when a supported CLI is missing.
- **Packaged Chrome capabilities.** The installer ships hash-pinned TCP and inherited-pipe connectors and proves both on the installed payload.
- **Clean uninstall.** The release gate requires the application, shortcuts, registry entry, Start Apps entry, isolated Chrome profiles, and owned Chrome processes to be removed.

## Security shape

Skynet Desktop supports two browser-control shapes because they solve different problems:

- **Attach lane:** an isolated Chrome profile uses port `0`, then reads the ephemeral endpoint and browser token from `DevToolsActivePort`.
- **Owned pipe lane:** a launcher-owned browser exchanges `Browser.getVersion` through inherited pipe handles, with no TCP listener.

The attach profile never points at Chrome’s default signed-in user-data directory. A process already running as the same Windows user can still poll a live attach endpoint; the app discloses that residual risk and removes the disposable profile during uninstall.

## Supporting the project

Skynet Desktop is independent and unfunded. The app can show a dismissible sponsorship card once per day linking to [paypal.me/exzilcalanza](https://paypal.me/exzilcalanza).

That is sponsorship, not equity or investment. No feature is gated behind payment. The QR asset is a hash-pinned release member and the test suite asserts its decoded destination.

## Requirements

| | |
|---|---|
| **OS** | Windows 10 or 11, 64-bit |
| **Disk** | About 230 MB installed |
| **Admin rights** | Not required |
| **AI access** | At least one supported CLI/account session; unavailable providers are reported truthfully |

## Build from source

```bash
git -c core.autocrlf=true clone --branch v0.1.6 https://github.com/Zek21/skynet-desktop.git
cd skynet-desktop/desktop
npm ci
npm run verify:unsigned-ready
npm run build:installer
```

On Windows, retain the CRLF checkout shown above. The gate compares the exact bytes of the source and lockfile. The build uses the pinned local Electron 43.2.0 and electron-builder 26.15.3 packages. Python 3.11+ and Node 20+ are required. The canonical driver embeds a content-derived source identity before packaging.

The repository includes the exact Chrome connector sources referenced by `desktop/package.json`; a clone does not depend on files from the private development repository.

## Verification

The release gate requires three consecutive Windows passes for the same 0.1.6 installer. Each pass checks the following.

- exact `app.asar` member names and source hashes.
- package-lock identity and whole-file hash.
- Electron executable and runtime-tree identity.
- installer-to-unpacked payload binding.
- real silent install and Windows shell integration.
- live installed-app launch over an isolated DevTools port.
- real Pillow decode, port-0 attach, inherited-pipe, and connector-hash capability checks.
- silent uninstall with zero application, shell, isolated-profile, or owned-process residue.

Release approval binds the reviewable payload and wrapper configuration:

```text
sourceDigest        a0c4514018de61e041c6e6d8d9ce467d9ca67d91b76b061a08b410477db06649
wrapperConfigDigest feb4ec8d01dcf33723c20e2d0611e63e3684abd5c98afb70b921fe36cc53c7cd
appAsarSha256       a778b37df1e51f7be4481ba95b2c704d754cffe74e41cb6f921485f026ab0f23
```

Run these tests from the repository root.

```bash
python -m pytest -q
node --test tests/test_*.js
```

`tools/skynet_desktop_release_gate.py` is the maintainer publication gate. Its source-bound allowlist check additionally expects a committed review receipt from the maintainer workflow; a normal public clone does not fabricate that authorization record.

## Uninstalling

Use Windows Settings → Apps → Skynet Desktop → Uninstall, or run `Uninstall Skynet Desktop.exe` from the install folder.

## FAQ

**Is this affiliated with Anthropic, OpenAI, or Google?**

No. It is an independent client for their command-line tools.

**Does Skynet Desktop upload my files to its own server?**

No. It has no hosted backend or telemetry service. The provider CLIs communicate with their vendors under their own terms.

**Why is the installer about 95 MB?**

It bundles Electron/Chromium, as do VS Code, Slack, and Discord.

**Why is it unsigned?**

The project does not currently fund a commercial code-signing certificate. Verify the published SHA-256 or build from source.

**macOS or Linux?**

Not yet. The release gate and installer integration are currently Windows-specific.

## Related

- [Skynet AI](https://github.com/Zek21/Skynet-AI)
- [firefox-cdp](https://github.com/Zek21/firefox-cdp)

## License

[MIT](LICENSE)

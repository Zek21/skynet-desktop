# Security

## Unsigned Windows binary

Skynet Desktop 0.1.3 is not Authenticode-signed. Windows SmartScreen may warn because the project has no paid publisher certificate. Treat that as a real trust limitation.

Verify the installer before running it:

```powershell
Get-FileHash -Algorithm SHA256 .\Skynet-Desktop-Setup-0.1.3-x64.exe
```

Expected SHA-256:

```text
4fd815622d6fc24c37bb46a611af340b094508ab66a897d3c5a0d5abfcbcf15f
```

If it differs, do not run the file. The complete release source is published in this repository.

## Release verification

The fail-closed release gate binds:

- the exact source-member set and hashes in `app.asar`;
- the whole package lock and pinned Electron/electron-builder versions;
- the declarative wrapper configuration and NSIS include;
- the two packaged Chrome connector source hashes;
- the installer’s embedded application and unpacked payload tree;
- a real install, installed-app UI launch, capability smoke, uninstall, and cleanup audit.

The accepted 0.1.3 release identities are:

```text
installerSha256     4fd815622d6fc24c37bb46a611af340b094508ab66a897d3c5a0d5abfcbcf15f
sourceDigest        0c5d6e828e7ad68a7e38f0107339658ca05c538eba7eeadd8a5f618cf0c33b5b
wrapperConfigDigest eb523503911139e59a7cb3736728b1b1bc27f2d6d67f48ec592d57a415140205
appAsarSha256       a57dd3ad4f080eb647da1b8f3c505c407a1ca6d9bd39ccb2513ce2bfcd2de567
```

## Browser-control boundaries

- The attach lane uses port `0` and a disposable `%LOCALAPPDATA%\Skynet\ChromeAttach\Active` profile, never Chrome’s default signed-in profile.
- The owned lane uses inherited DevTools pipe handles and proves `Browser.getVersion` without opening a TCP listener.
- A process already running as the same Windows user can potentially poll a live attach endpoint. This residual risk is disclosed rather than hidden.
- Uninstall must remove the attach/pipe profiles and every Chrome process whose command line is bound to those exact owned roots. The release gate fails if any remain.

## Application data

- No Skynet Desktop telemetry, analytics, or hosted backend.
- Provider CLIs communicate with their vendors under those vendors’ terms.
- The Electron renderer is context-isolated; local sidecar bearer tokens are not exposed as ordinary renderer globals.
- Unknown or unavailable provider state is shown as unknown/unavailable, not synthesized as ready.

## Reporting a vulnerability

Use a [private GitHub security advisory](https://github.com/Zek21/skynet-desktop/security/advisories/new) for exploitable issues. Use a normal issue for non-sensitive bugs.

## Supported versions

Only the latest pre-1.0 release receives fixes.

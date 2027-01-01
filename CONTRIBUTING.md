# Contributing to WinSight

Thanks for your interest! WinSight is a free, open-source security suite for Windows.
Contributions of code, tests, docs, and bug reports are all welcome.

## Ground rules

- **Read-only by default.** WinSight tools observe and report; they must never
  silently modify or delete user data. Anything that changes the machine (a firewall rule,
  a quarantine, ending a process) is started or confirmed by the user, and reversible where
  Windows allows it.
- **No telemetry.** The suite is local-only. Network calls (e.g. reputation lookups)
  must be opt-in and user-keyed.
- **Transparency.** This is a security tool, code must be auditable. Prefer clear,
  documented implementations over clever ones.

## Project layout

```
src/        tool libraries, shared application layer, CLI, WPF dashboard and MCP server
tests/      xUnit unit, integration, frontend and localization tests
installer/  multilingual Inno Setup definition
scripts/    dependency audit, packaging and installer validation
docs/       installation, detection, architecture, security and validation documents
```

Tools are pure data producers; presentation lives in the `winsight` CLI via
`Reporting`. See `docs/ARCHITECTURE.md`.

## Building and testing

The code targets **.NET 10 LTS (`net10.0-windows10.0.19041.0`)**. Use a Windows version supported
by the [current .NET 10 OS matrix](https://github.com/dotnet/core/blob/main/release-notes/10.0/supported-os.md);
the primary client qualification scope is Windows 11 x64. Windows 10 22H2 is absent from that matrix,
although the unchanged installer accepts build 19045. The API target and installer acceptance do not
establish OS support or runtime qualification. Windows Server CI supplies additional build/test evidence.

```powershell
dotnet restore winsight.sln
dotnet build winsight.sln -c Release --no-restore
dotnet test winsight.sln -c Release --no-build
```

Build the x64 candidate from the repository root. Run the installer test only in a clean,
disposable Windows VM. It installs and uninstalls software for the current user.

```powershell
./scripts/Build-Release.ps1 -Version 0.17.1 -Architectures x64 -DisableSignature
./scripts/Test-Installer.ps1 `
  -InstallerPath out/release/winsight-v0.18.0-win-x64-setup.exe `
  -Version 0.17.1 -Architecture x64
```

Developer workstations build and exercise x64 only. Native Arm64 build, full tests, packaging and
installer execution belong to the `windows-11-vs2026-arm` CI runner; privileged qualification is
performed later on an isolated VM.

CI builds/tests on Windows, audits dependencies, constructs x64 and Arm64 packages,
and executes each installer plus the trilingual WPF smoke test on a native runner.
The same lifecycle negotiates with the installed MCP server and verifies that every
published MCP tool remains read-only and non-destructive.
**All checks must be green** before a PR is merged or a release is published.

## Coding standards

- Follow `.editorconfig` and the existing style; `TreatWarningsAsErrors` is on.
- Write repository documentation in English. Product translations belong only in localization
  resources and installer language files; do not embed localized UI labels in documentation.
- Add tests: pure logic as unit tests, real-system behavior as integration tests.
- A page or window of the dashboard belongs in the layout tests (`DashboardWindowTests`, `DialogLayoutTests`). They
  check every language at several sizes for cut or overlapping text. Set `WINSIGHT_LAYOUT_PICTURES` to a folder to
  also get the pictures; the two in the README come from `PublishedPictureTests`.
- Native interop stays behind an interface with a managed fallback where practical.
- Architecture-specific code needs native x64 and Arm64 coverage or a documented,
  fail-closed reason why it cannot run on one of them.
- Installer changes must preserve least privilege and clean uninstall. Setup never installs the
  firewall service: registering it stays a separate, explicit administrator action.
- MCP tools must remain local-stdio, bounded and read-only. New evidence fields need
  an explicit privacy review; never expose a mutation tool merely because a scanner
  can identify a Windows object.
- Say what was observed and what could not be checked. Never overstate a protection.
- Keep personal paths, machine and account names, and raw scan output out of code, tests,
  documents and pull requests.

## Commit & PR process

1. Branch from `main`.
2. Use clear, conventional commit messages (`feat(scope): …`, `fix(scope): …`).
3. Update `README.md` and `CHANGELOG.md` when behavior changes.
4. Open a PR using the template; ensure CI is green.
5. A maintainer reviews and merges.

## Reporting bugs / requesting features

Use the issue templates. For **security vulnerabilities**, do NOT open a public
issue, see [SECURITY.md](SECURITY.md).

By contributing, you agree that your contributions are licensed under the project's
[GPL-3.0-or-later](LICENSE) license.

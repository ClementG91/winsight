# Installing WinSight

WinSight is distributed as a per-user installer and as a portable ZIP. Both are
self-contained: the .NET runtime is included, once, beside the three executables that share it,
and no account, service or telemetry component is installed. Keep the files together: an
executable copied out of its folder does not start.

## Choose the correct download

| Windows device | Installer | Portable archive |
|---|---|---|
| Intel or AMD 64-bit PC | `winsight-vX.Y.Z-win-x64-setup.exe` | `winsight-vX.Y.Z-win-x64.zip` |
| Windows on Arm PC | `winsight-vX.Y.Z-win-arm64-setup.exe` | `winsight-vX.Y.Z-win-arm64.zip` |

The x64 installer deliberately refuses to install on Arm when the native Arm64
package is available. 32-bit x86 Windows is not supported.

## Windows qualification baseline

- Windows 11 x64, on an edition/version within Microsoft's .NET 10 support lifecycle,
  is the runtime qualification target. See the [current evidence and remaining gates](PRODUCTION_READINESS.md).
- Native Arm64 packages have CI build, test and installer coverage. Privileged Arm64
  runtime behavior still needs its own VM qualification.
- Windows 10 22H2 compatibility is unqualified. Its ESU status does not establish .NET 10
  or WinSight support; the [official .NET 10 OS matrix](https://github.com/dotnet/core/blob/main/release-notes/10.0/supported-os.md)
  lists specific Windows 10 LTSC editions, but not 22H2.

The installer currently accepts builds from 19045. This technical installation threshold
does not confer support or qualification on every accepted Windows version. The build target
`windows10.0.19041.0` likewise identifies an API contract, not a tested operating system.
Windows Server and x64 emulation on Arm64 remain outside the desktop runtime qualification;
32-bit x86 packages are not provided. Production readiness remains unestablished.

## Installer

**Upgrading on x64?** The upgrades from v0.17.0 and v0.16.5 to v0.17.1 [passed on the published files](validation/2026-12-15-v0.17.1-x64-published-qualification.md).
From v0.16.5, go directly to v0.17.1: that upgrade
[failed with the v0.17.0 installer](validation/2026-12-13-v0.17.0-x64-published-qualification.md). Check
[production readiness](PRODUCTION_READINESS.md) before relying on an in-place upgrade from another
version. The examples below use v0.17.1.

1. Download the installer matching the processor architecture.
2. Verify its checksum using the adjacent `.sha256` file (see below).
3. Run the installer and select English, French or Spanish.
4. Launch **WinSight** from the Start menu.

The default installation is per-user under `%LOCALAPPDATA%\Programs\WinSight` and
does not request elevation. The installer adds Start-menu shortcuts, offers an
optional desktop shortcut, and registers a normal Windows uninstaller. It does not
change `PATH`, install a driver or enable firewall enforcement.

The optional Explorer **Check signature with WinSight** command follows the selected installation
scope: it is stored under the current user's Classes hive for a per-user install and under the
machine Classes hive for an all-users install. The uninstaller removes it from that same hive.

If you intend to use the optional outbound-firewall service, install for **all users**
instead — the default per-user directory is user-writable, and the service refuses to
register from it.
See [Optional outbound-firewall service](#optional-outbound-firewall-service).

The installed `winsight.exe mcp` mode is an on-demand local MCP child process for AI
clients. The installer does not enable it, add it to startup, create a service or
open a network port. See [`MCP.md`](MCP.md) before connecting an AI client.

## Optional VirusTotal reputation

VirusTotal is disabled by default. Each user who wants reputation enrichment must
create their **own** VirusTotal Community account/API key. The project maintainer must
never embed, publish or share a single project key: that would expose a credential,
mix users' quota and remove meaningful consent for sending hashes to a third party.

For an interactive installation, open **Settings** in the WinSight header, paste the
key and choose **Save securely**. A successful save closes the dialog and confirms the
result in the main window. WinSight validates the key's format locally; it does not call
an unrelated VirusTotal endpoint merely to label the credential "valid". Provider access
is established by the next explicit lookup. The key is encrypted at rest with Windows
DPAPI for the current account, is available immediately, and is never written to reports
or exports. The decrypted dashboard key stays in process memory rather than being copied
to the process environment, and WinSight removes `WINSIGHT_VT_KEY` from child processes
it launches. Choose **Disable** in the same dialog to remove the encrypted key.

For a standard Community key, WinSight coordinates dashboard and CLI requests with a
persistent per-user guard: no more than 4 lookups in any rolling 60-second window,
500 in a UTC day, or 15,500 in a UTC month. It does not retry a rejected or HTTP 429
request. Activity made through the VirusTotal website or another application is not
visible to this local counter, so the provider's remaining quota is always final.
Community access is for personal/non-commercial use only; a business, commercial or
government workflow requires an appropriate VirusTotal Premium agreement. See the
official [Public API rules](https://docs.virustotal.com/reference/getting-started)
and [quota reset behaviour](https://docs.virustotal.com/docs/consumption-quotas-handled).

Managed deployments and portable CLI automation can instead set the user environment
variable below. It takes precedence over the dashboard's encrypted setting:

```powershell
# Run as the normal Windows user; no Administrator shell is required.
[Environment]::SetEnvironmentVariable("WINSIGHT_VT_KEY", "PASTE-YOUR-OWN-KEY", "User")
```

Close and reopen WinSight after setting an environment variable. To remove it again:

```powershell
[Environment]::SetEnvironmentVariable("WINSIGHT_VT_KEY", $null, "User")
```

Never put the key in a bug report, exported scan, repository file or screenshot.
WinSight submits only SHA-256 lookups for a bounded number of flagged, existing
files. A blank VirusTotal result is expected when the key is absent, the target file
is missing (there is nothing to hash), the lookup is disabled in MCP mode, the hash
is unknown to VirusTotal, or the user's quota/network is unavailable.

## Portable archive

Extract the ZIP to a directory you control, then run `winsight-dashboard.exe`.
Administrators and automation users can run `winsight.exe --help`. Keep the files
inside the archive together, including the `_manifest` SBOM directory.

## Optional outbound-firewall service

WinSight ships `winsight-firewall-service.exe`, an opt-in LocalSystem service that is
**not installed by the per-user setup**. Registering it requires Administrator rights.
It starts in audit-only mode. An elevated operator may then enable per-application WFP
filtering through the dashboard's authenticated IPC flow; the dashboard reports desired
mode separately from effective runtime state and claims filtering only after the running
service proves every stored block was applied. An elevated operator can also have applications
without a rule blocked until you answer; see [ADMINISTRATION.md](ADMINISTRATION.md#asking-about-unknown-applications).

> **The default per-user install directory cannot host this service.** A LocalSystem
> service whose binary sits where an unprivileged account can rewrite it is a privilege
> escalation waiting to happen, so `install` refuses that path outright:
>
> ```text
> .\winsight-firewall-service.exe install
> [FW_INSTALL_PATH_WRITABLE_BY_UNPRIVILEGED]
> ```
>
> Exit code 1, and no service is created. This is the trust check doing its job, not a
> bug — but it means `%LOCALAPPDATA%\Programs\WinSight`, where the installer lands by
> default, is not a directory the firewall service can be registered from. Use either:
>
> - **the portable ZIP**, extracted to a directory only administrators can write, such as
>   `C:\Program Files\WinSight`; or
> - **the installer run elevated**, choosing "Install for all users" so it installs under
>   `C:\Program Files` instead.
>
> Everything else — every scanner, the dashboard, the CLI — works normally from the
> default per-user install. Only outbound firewall enforcement needs the protected path.

From an **elevated** (Administrator) console, in a directory that only administrators
can write to (see the note above — the default per-user install directory will be
refused):

```powershell
# Register the demand-start, LocalSystem service (initially audit-only)
.\winsight-firewall-service.exe install

# Check registration, or remove it
.\winsight-firewall-service.exe status
.\winsight-firewall-service.exe uninstall

# Read-only WFP interop probe: opens the Windows Filtering Platform engine and counts
# existing filters, then closes. It never adds or changes a filter, so connectivity is
# untouched. Useful to confirm WFP access before any enforcement work.
.\winsight-firewall-service.exe wfp-selftest

# Read-only native state queries remain available.
.\winsight-firewall-service.exe wfp-status
.\winsight-firewall-service.exe wfp-block-status "C:\full\path\to\app.exe"

# This reads durable intent only; it cannot prove the running WFP state.
.\winsight-firewall-service.exe enforce-status
```

`uninstall` is an ordered recovery operation, not a bare `DeleteService`: it stops the service,
waits for `Stopped`, removes current dynamic WFP objects plus any legacy static WinSight residue, and
deletes SCM registration only after cleanup succeeds.

Direct mutation aliases such as `wfp-provision`, `wfp-filter-add`, `wfp-block-add`,
`enforce-enable`, `enforce-disable`, `block-app` and `allow-app` are intentionally
disabled with `[FW_DIRECT_MUTATION_DISABLED]`. They cannot bypass service authorization.
Set policies, enable enforcement and use emergency disable only through the dashboard;
the LocalSystem service authenticates the caller and performs the serialized storage,
SCM start-mode and WFP transaction.

Before trusting a status, independently verify the SCM registration, running state and
LocalSystem identity. Pipe reachability is not proof that a service is installed. Native
SCM, multi-user IPC, DACL and WFP behavior still requires the isolated-VM protocol; local
unit tests do not qualify this feature for production.

## Integrity and provenance

Verify a download in PowerShell:

```powershell
$artifact = "winsight-v0.17.1-win-x64-setup.exe"
$line = [IO.File]::ReadAllText("$artifact.sha256").TrimEnd("`r", "`n")
$match = [regex]::Match($line, '^(?<hash>[0-9a-f]{64})  (?<name>[^\\/]+)$')
if (-not $match.Success -or $match.Groups['name'].Value -cne $artifact) {
    throw "Malformed or misbound WinSight checksum file"
}
$expected = $match.Groups['hash'].Value
$actual = (Get-FileHash $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -cne $expected) { throw "WinSight checksum mismatch" }
```

GitHub releases also carry a build-provenance attestation. The project currently
does **not** have a public Authenticode code-signing certificate, so Windows may show
a SmartScreen unknown-publisher warning. A valid checksum and GitHub attestation
protect integrity and provenance, but they are not a substitute for Authenticode.

## Managed and silent installation

```powershell
# Per-user, silent, no automatic launch
./winsight-v0.17.1-win-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART

# Explicit language: english, french, or spanish
./winsight-v0.17.1-win-x64-setup.exe /LANG=french
```

Use the architecture-specific artifact in deployment tooling. Do not redistribute
an x64 package as a native Arm64 package.

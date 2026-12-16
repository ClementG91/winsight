# Administration guide

For the person who deploys WinSight on machines they are responsible for. If something is already
broken, go straight to [`RECOVERY.md`](RECOVERY.md).

## Deployment models

| Model | Install path | Elevation | Firewall service |
|---|---|---|---|
| Per-user (installer default) | `%LOCALAPPDATA%\Programs\WinSight` | none | **not available** |
| Machine-wide | `C:\Program Files\WinSight` | required | available |
| Portable ZIP | anywhere you extract it | none to scan | available only from a protected path |

The read-only scanners work in every model. The **outbound firewall service is deliberately not
installed by setup** - it registers a LocalSystem service and mutates the Windows Filtering Platform,
which is not something an installer should do without an explicit decision.

### Machine-wide install

Run setup elevated and choose the machine-wide option, or:

```powershell
winsight-v<version>-win-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR="C:\Program Files\WinSight"
```

The install directory must be one **no unprivileged principal can write**. This is not advice: the
service verifies it and refuses to register otherwise. Since the executables share one .NET runtime
in that directory, the check covers every file and folder in it, not only the path to the service
executable: the service loads those files as SYSTEM. You can check a candidate path before
committing to it, without changing anything:

```powershell
& "C:\Program Files\WinSight\winsight-firewall-service.exe" install-path-trust-check "C:\Program Files\WinSight\winsight-firewall-service.exe"
```

`[FW_INSTALL_PATH_TRUSTED]` and exit 0 means the path is acceptable. Any other result names the
specific reason - see the table in [`RECOVERY.md`](RECOVERY.md).

## The firewall service

### Register and start

From an **elevated** console:

```powershell
& "C:\Program Files\WinSight\winsight-firewall-service.exe" install
sc.exe start WinSightFirewall
```

It starts in **audit-only**. Nothing is filtered until someone arms it deliberately.

Registration also applies a checked SCM profile: an unrestricted service SID, only
`SeChangeNotifyPrivilege`, `SeImpersonatePrivilege` and `SeSystemProfilePrivilege`, and recovery
actions of restart after 5 seconds, restart after 30 seconds, then restart after 60 seconds. The SCM
repeats that final 60-second action for subsequent failures and resets the failure count after one
hour. Recovery applies to non-crash failures too. A configuration failure rolls registration back
instead of leaving a partially hardened LocalSystem service. WinSight keeps the SCM's standard
service DACL: ordinary authenticated users may query it but cannot start, stop, delete or
reconfigure it. It does not claim protected-service status; that Windows model requires a
compatible signed-service chain.

### Verify what it is actually doing

```powershell
& "C:\Program Files\WinSight\winsight-firewall-service.exe" enforce-status
& "C:\Program Files\WinSight\winsight-firewall-service.exe" wfp-status
& "C:\Program Files\WinSight\winsight-firewall-service.exe" wfp-block-status "C:\path\to\app.exe"
```

`enforce-status` reports the **persisted desired mode**, and says so - it deliberately does not claim
to know the live runtime state, because only the running service can prove that. `wfp-status` reports
the actual WFP objects. Trust `wfp-status` over any UI when the two disagree, and treat a disagreement
as a defect worth reporting.

### Arming enforcement

Enforcement can only be enabled through the **elevated dashboard**, over authenticated IPC. There is
no command-line path, and the direct mutation verbs are permanently disabled:

```
[FW_DIRECT_MUTATION_DISABLED]
```

That is the security property, not a missing feature. A command line that could arm the machine would
be a command line an attacker could use.

Arming order: Outbound firewall → Start analysis → Block an app → Enable enforcement → confirm.

### Asking about unknown applications

Outbound firewall → Start analysis → **Ask for unknown apps…**. Windows asks for an administrator, then a
window lists the applications already seen using the network. Tick the ones to allow always, then **Start
asking**. From then on, an application without a rule is blocked and a window asks you about it.

- The first attempt always fails: after allowing an application, try again in it.
- *Until restart* answers end when the firewall service or Windows restarts, and need no administrator.
  *Always* answers are stored as rules, and Windows asks for an administrator.
- **Keep the dashboard running.** Without one for 30 seconds, applications without a rule are allowed
  again. The ones you blocked stay blocked. Asking resumes when a dashboard is back.
- **Stop asking** allows applications without a rule and keeps your rules. **Emergency disable** lifts
  everything.
- An application whose folder changes at each update is asked about again after the update.
- **Before installing a version older than 0.18.0, stop asking.** An older service does not know this
  setting.

### Emergency disable

The kill switch is in the dashboard: **Emergency disable**. It returns the machine to audit-only and
lifts every WinSight filter. It is designed to be safe to press when you are unsure.

Confirm afterwards, and do not take the dialog's word for it:

```powershell
& "C:\Program Files\WinSight\winsight-firewall-service.exe" wfp-status
```

Expect `provider: absent, sublayer: absent, permit-filter: absent`.

### Remove the service

```powershell
& "C:\Program Files\WinSight\winsight-firewall-service.exe" uninstall
sc.exe query WinSightFirewall
```

The elevated uninstall verb stops the service, removes current dynamic objects and any legacy static
WinSight namespace, and only then deletes registration. `sc.exe query` must end with error **1060**
(service does not exist).

Uninstalling a machine-wide installation runs this verb first when the registered service runs that
installation's own `winsight-firewall-service.exe`, so no LocalSystem service is left pointing at a
deleted file and no block outlives the product. A service registered from any other location is not
that installation's and is left alone. If the verb fails, the uninstall stops before removing
anything - the installation stays whole and the service keeps its program - and says which commands
remove the service (the verb from an elevated console, or `sc.exe stop` then `sc.exe delete WinSightFirewall`:
its filters are dynamic and end with the service); then run the uninstall again. A silent uninstall
(`/VERYSILENT /SUPPRESSMSGBOXES`) stops the same way without a dialog and records it in the log given
with `/LOG`. The uninstaller's first phase does not relay the exit code, so check the log or the
`Uninstall` registration rather than the exit code.

## Where state lives

| Path | Contents |
|---|---|
| `%ProgramData%\WinSight` | Policy store, ACL-protected, machine scope |
| `%LOCALAPPDATA%\WinSight` | Per-user dashboard settings and alert journal |
| Windows service `WinSightFirewall` | The privileged component |

The policy store's trust is re-checked before every read and write. A store WinSight cannot trust
recovers to audit-only with a diagnostic rather than being partially honoured.

## Operating notes

- **Start with Windows** is a per-user choice in the dashboard settings, off by default. It writes one
  value, `WinSight`, in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and starts the dashboard in the
  notification area, without elevation.
- **Enforcement survives reboots**, because the desired mode is persisted and the service is
  boot-registered. Verify with `wfp-status` after a reboot rather than assuming.
- **No telemetry.** The only outbound connection is the optional VirusTotal hash lookup. It is off
  until a key is supplied; scans then look up flagged files, rate-limited per user.
- **Scanners are read-only.** `winsight.exe` exits non-zero when anything notable is found, which
  makes it usable from a scheduled task or monitoring hook.
- **Unsigned binaries.** Until the project holds a code-signing certificate, Windows will warn on
  first run. Verify what you downloaded using [`RELEASE.md`](RELEASE.md) before granting it
  Administrator rights.

## Validating a deployment yourself

The scripts that qualify a build ship inside the package. On an **isolated VM**, never a production
machine:

```powershell
& "C:\Program Files\WinSight\Test-WfpValidation.ps1" -ContractSelfTest
& "C:\Program Files\WinSight\Test-TrustBoundary.ps1" `
    -ServicePath "C:\Program Files\WinSight\winsight-firewall-service.exe" `
    -HostileAccount '<dedicated standard user>'
& "C:\Program Files\WinSight\Test-IpcBoundary.ps1" `
    -ServicePath "C:\Program Files\WinSight\winsight-firewall-service.exe"
```

Full procedure and expected counts: [`validation/VM_QUALIFICATION_KIT.md`](validation/VM_QUALIFICATION_KIT.md).

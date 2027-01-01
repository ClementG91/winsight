# WinSight vs Objective-See: capabilities and remaining gaps

Objective-See is the reference for "free, local, no-telemetry security tools that treat the operator
as an adult". This is an honest, tool-by-tool comparison.

Two structural differences shape everything below:

- **Objective-See ships a dozen separate apps; WinSight is one.** That is WinSight's advantage and
  is not worth giving up: a single scan surface, one alert journal, one language setting.
- **The response models differ.** WinSight implements detection and alerts plus explicit WFP
  network rules. It can quarantine a per-user startup item, suspend or end a program named by a ransomware
  alert, and block unknown applications until you answer. It suspends nothing by itself, and it cannot hold
  a first connection: that attempt fails. The existence of a Windows surface does not establish parity.

## Tool-by-tool

| Objective-See | What it does | WinSight today | Gap |
|---|---|---|---|
| **BlockBlock** | Persistence monitoring with a user response that can remove the detected persistence | **Guardian** - live registry/file surfaces and a decision window per new item: **Allow** (a journalled rule that silences the item; listed by `winsight rules`, undone by `winsight revoke`), **Block** (quarantine-then-remove after revalidation; undone by `winsight restore`) or decide later, with the coalesced tray balloon as fallback | Parity for the user-privilege vectors (HKCU Run/RunOnce, per-user Startup files). HKLM, services, tasks and WMI still offer Allow only, until the service response tier ships. |
| **KnockKnock** | One-shot persistence enumeration with #unsigned/#nonApple filters | **Persistence scan** - 36 autostart surfaces with signature verdicts, filterable with `--unsigned`/`--nonmicrosoft` | Comparable purpose and triage filters; surface counts across operating systems do not prove equal detection. |
| **LuLu** | Blocks unknown outgoing connections pending a user decision | **Outbound firewall** - WFP per-app rules, enforcement opt-in, survives reboot; optionally blocks applications without a rule and asks | The first attempt fails instead of waiting for the answer. Windows' shared service host is never asked about, and without a running dashboard unknown applications are allowed. Decisions are per application, not per address. |
| **RansomWhere?** | Detects suspicious encryption and can suspend the process for a user decision | **Ransomware protection** - canaries, rename/delete burst, entropy-on-write, opt-in; plus `winsight holders <path>` (unelevated Restart Manager identification of processes holding a file) and separately confirmed `winsight suspend|resume|terminate <pid> --confirm` actions | The alert opens a window that lists the programs that may be responsible, to suspend, resume or end. The program is not suspended before you choose, and it may not be found, above all without elevation. |
| **OverSight** | Webcam/mic activation alerts | **Camera/mic watch** - the Windows consent store (event-driven `RegNotifyChangeKeyValue` watcher, with polling as fallback) plus live Core Audio sessions and the Media Foundation camera activity monitor, tray alert, journalled; plus a process-level locator that maps a desktop app's device use (by image path) and a packaged app's (by package family) to revalidated process identities | Process identification is surfaced by `winsight av --watch`, which names the process per activation, for desktop and packaged apps alike, and by the dashboard alert and journal since v0.16.0. Detection with a physical webcam and microphone has not been checked by hand yet. From the alert, an application can be allowed for good or closed. Closing it does not keep it from coming back. |
| **Netiquette** | Network connection list | **Connections scan** - with process attribution | Similar inventory; comparative coverage and latency have not been measured. |
| **TaskExplorer** | Process explorer with signatures, libraries, network, and #unsigned/#nonApple filters | **Processes + Modules scans, plus `process <pid>`** - lineage, unsigned modules and live external sockets in one view, filterable with `--unsigned`/`--nonmicrosoft` | Similar triage data and filters on the CLI; the auto-refreshing dashboard task view is pending; no measured feature or detection equivalence. |
| **What's Your Sign?** | Signature info in the file manager | **`winsight sign <path>`** and an out-of-process Explorer verb (`HKA\Software\Classes\...` -> `--signature "%1"`) reporting Authenticode state, signer, anchor, revocation and MD5/SHA-1/SHA-256 | Parity on the entry point: installer scope selects HKCU or HKLM and uninstall removes the same key; portable installs retain manual per-user register/unregister commands. The modern Windows 11 packaged `IExplorerCommand` and an opt-in VirusTotal view remain out of scope; no in-process shell extension by design. |
| **ReiKey** | Keyboard event-tap (keylogger) detection, with a real-time alert on new taps | **Keyboard interception scan** - filter drivers on the keyboard/mouse stacks, with signature verdicts; plus a live `InputFilterWatcher` that alerts the moment a keyboard/mouse class filter is added or removed | Real-time class-filter alerting is available through `winsight input --watch`; surfacing it in the dashboard UI and per-device-instance `Enum` filters are pending. Still a different layer from user-mode keyboard hooks. |
| **DHS** | Dylib hijack scanner | **Hijack scan** - unquoted command lines, writable service directories and PATH entries, and **phantom imports**; **modules scan** flags unsigned/untrusted loaded modules | Windows-specific exposure checks; dynamic library-loading coverage remains incomplete. |
| **KextViewr** | Kernel extension viewer | **Drivers scan** - registered kernel drivers, start disposition and signature verdicts | Registered inventory does not establish which drivers are currently resident. |
| **DoNotDisturb** | Physical-access ("evil maid") detection | **Presence scan** - resume timeline and Windows wake source | Narrower evidence; unknown wake sources and activity without a recorded wake remain unresolved. |

The response distinctions above follow the official descriptions of
[BlockBlock](https://objective-see.org/products/blockblock.html),
[LuLu](https://objective-see.org/products/lulu.html) and
[RansomWhere?](https://objective-see.org/products/ransomwhere.html) and
[OverSight](https://objective-see.org/products/oversight.html), rechecked on 2026-09-14.
This is a capability comparison, not a comparative effectiveness benchmark.

### WinSight's additional integration and Windows-specific capabilities

- **Command-line triage on autostart entries.** WinSight inspects arguments as well as file
  signatures, including signed Windows interpreters that execute a separate payload. This adds
  context that a trusted executable signature alone cannot provide.
- **An MCP server**, so any LLM can run the read-only scanners, pivot onto a single process, and read
  the detection history.
- **DNS cache, browser extensions, trusted-root certificates, hosts file** scanners.
- **A local alert journal** surviving suppressed toasts, surfaced in-app and over MCP.
- **A Controlled Folder Access posture report.** WinSight reports Defender Controlled Folder
  Access's configured and
  observed operational posture and links to the Windows control. It does not treat a configured
  value alone as proof that a particular write will be blocked.
- **Three languages**, and a single unified UI.

## Why some checks differ from their macOS counterpart

- **Keyboard interception.** Windows has no documented way to list `SetWindowsHookEx` hooks, so a direct
  ReiKey port is not possible. WinSight reports filter drivers on the keyboard and mouse stacks, which
  see every keystroke before any application.
- **Drivers.** Without elevation, Windows returns zeroed load addresses for resident drivers. The scan
  reads what is registered and says when Windows loads it; it does not claim to know what is resident.
- **Hijacking.** Findings are graded by whether the current user could exploit them on this machine,
  settled by Windows' own access check and without writing a probe file. Only declared imports are read:
  a library fetched at run time through `LoadLibrary` is not visible to it.
- **Physical access.** Logon failures and device arrival dates need elevation, so `presence` reads the
  resume timeline and its recorded wake source, and says when Windows did not record a cause.
- **Write attribution.** Naming the process behind a write needs elevation. An alert without an author
  says why it has none.

## Deliberately not planned

- **Blocking file or registry writes.** It needs a driver and a separate safety qualification.
- **An in-process Explorer extension for signatures.** It would be a crash surface in every file window.

## The bar this sets

WinSight combines Windows-specific scanners, a shared alert journal, an MCP interface and three
languages in one application. That integration is useful, but it does not establish superiority in
detection, prevention, false positives, latency or resource use. No controlled comparative benchmark
has established those claims.

What is planned is in the [roadmap](ROADMAP.md). What each release is qualified for is in
[`PRODUCTION_READINESS.md`](PRODUCTION_READINESS.md).

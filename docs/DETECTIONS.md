# Detection coverage and limits

WinSight is a read-only visibility and triage suite. A **notable** result is a signal
to investigate, not proof of malware. Except for an explicitly configured optional
VirusTotal lookup, analysis stays on the device.

## What is detected today

| Area | Evidence and notable signals | User action |
|---|---|---|
| Persistence | 36 Windows autostart families, including registry Run keys, services/drivers and `ServiceDll` (in `Parameters` or in the service key), scheduled tasks, Winlogon logon hooks, AppInit, IFEO/SilentProcessExit, WMI subscriptions, startup folders, LSA packages, print monitors/providers, credential providers, network providers, browser helper objects, Windows Load/Run values, COM hijacks, screensavers, .NET profiler injection, logon scripts (`UserInitMprLogonScript`), cmd `AutoRun`, Group Policy scripts, Office add-ins and the `Office test` key, multimedia drivers (`Drivers32`), `SharedTaskScheduler` and the Remote Desktop initial program. Images are Authenticode checked. | Inspect details, reveal the validated file location, or open Windows Startup apps. |
| Autostart command lines | A Windows-signed interpreter (`rundll32`, `mshta`, `regsvr32`, `powershell`, `wscript`, `msbuild`, … ) handed a payload its signature does not cover: fetched from a URL or share (`RemotePayload`), read from a per-user or temporary location (`PerUserPayload`), carried inline or encoded (`EncodedCommand`), or run through a scriptlet registration (`ScriptletCom`). Reported in `commandLineConcern`. | Read the entry's full command line, and identify what the interpreter is being pointed at. |
| Camera and microphone | Current and historical Capability Access usage, with the readable name of Store apps beside their package family; live alerts in the CLI and dashboard that name the process when it can be identified; a timeline of past uses (`winsight av --history`). | Identify the application and open Windows privacy settings. |
| Network connections | IPv4/IPv6 TCP and UDP owner, process image and signature; external established connections with unsigned/untrusted owners, owners trusted only through a user-installed root, or owners whose image cannot be named, are notable. | Inspect the executable and open Resource Monitor. |
| Network usage | What each application received and sent over 1 to 60 days, with its signature, and the total per day or hour (`winsight usage`, dashboard chart, MCP). Every item is informational: a volume is not a detection. | Check an application you do not recognize, or one that sends far more than it receives. |
| New on the network | An application the history had not shown before, announced once by the dashboard when the switch is on (off by default). Unsigned is notable, a file that is gone or could not be checked is unverified, signed and Store applications are informational. | Check an application you do not recognize; block it with the outbound firewall if needed. |
| Network settings | DNS servers (by hand, by policy or from the network), DNS rules for some names, proxies of the user, the computer, Windows services and environment variables, and proxy scripts (`winsight netconfig`). Notable: a script fetched over plain HTTP, and a proxy on this computer whose program is unsigned, untrusted, or trusted only through a user-installed root. | Compare with what you, your employer or your VPN set. |
| Remote access | Remote Desktop (on or off, Network Level Authentication, port, security layer, session shadowing by policy, members of the Remote Desktop Users group), Remote Assistance (control, offers without invitation), WinRM (startup, listeners, unencrypted traffic and Basic passwords allowed by policy) and the OpenSSH server (`winsight remote`). What is on now and what is set to come back are said apart, and whether a connection gets through is not measured. Notable: Remote Desktop on without Network Level Authentication, Remote Desktop on with a group of every account (Everyone, Users, Domain Users...) in its group, shadowing without the user's consent, and WinRM set up with unencrypted traffic or Basic allowed, also while its service is stopped. | Turn off what nobody uses, from Windows' Remote Desktop settings or the policy that set it. |
| Changes | Items added, removed or modified since a saved reference, in twelve checks: persistence, camera/microphone, network settings, remote access, extensions, certificates, hosts, input drivers, protections, kernel drivers, hijack exposure and firewall rules (`winsight changes`, dashboard, MCP), or between two saved JSON reports (`winsight diff`). A change keeps the severity of the item; a removed item is informational. | Compare with what you installed or updated since. |
| DNS | Resolver-cache records and administrator-only live ETW queries. | Correlate domains with activity and open Windows network settings. |
| Browser extensions | Firefox-family extensions (Firefox, LibreWolf, Waterfox, Floorp, Zen), flagged when loaded for one session from `about:debugging`, placed outside the profile by another program, or unsigned. Chromium-family extension identity and high-reach permissions such as all-sites (including content scripts that match every site), cookies, debugger or native messaging, across Chrome, Edge and Brave with their pre-release channels, Chromium, Vivaldi, Opera and Opera GX. Extensions loaded from a folder (developer-mode "Load unpacked", `--load-extension`, or a sideloader's forged preferences entry) are read from the profile's preferences and always flagged; one on a network share is named without being opened. High reach is flagged on an extension that does not come from a browser's store (its manifest's update channel is not the Chrome Web Store, Edge Add-ons or Opera add-ons; for Firefox, Mozilla did not sign it); on a store extension it is listed as "broad reach" without being flagged, since every password manager and AI sidebar has it. | Review the extension and open Windows installed apps when relevant. |
| Hosts file | Redirects to an external or private network address and blackholed security/update domains; common local ad-block sinks, and names reserved for private use (`.internal`, `.local`, `.home.arpa`, `.test`, `.localhost`) on a private address, are ignored. | Open the validated location and review the mapping. |
| Trust stores | `Root`, `TrustedPublisher` and `Disallowed`, machine and user. Flags a root or trusted publisher that only this user trusts (any program can add one without elevation), a private key on either, and, for roots, weak non-self-signed algorithms and undersized RSA keys, except the five 1024-bit roots Windows itself keeps in the machine store for old timestamps, matched by exact thumbprint. Distrust entries are listed, never flagged. `CA` is not read: an intermediate grants no trust of its own. | Review the certificate in Windows certificate management. |
| Processes | Process path, parent, command line, UTC creation identity and Authenticode status; unsigned/untrusted images and images trusted only through a user-installed root are notable. Parent/child drill-down rejects PID-reuse-inconsistent lineage. | Investigate unsigned or untrusted images and open Task Manager. |
| Loaded modules | Unsigned/untrusted DLLs, and DLLs trusted only through a user-installed root, loaded by accessible processes. The .NET native images Windows compiles into `%windir%\assembly\NativeImages_*` are never signed and are not flagged. Per-process joins require the same PID and process creation time. | Investigate injection or side-loading and open Task Manager; protected processes may be inaccessible. |
| Firewall rules | Enabled Windows Defender Firewall rules, program and port filters when available. | Review in the Windows Firewall console. |
| Antivirus protection | Antivirus products returned by the documented **Windows Security Center** `IWSCProductList`/`IWscProduct` interface: `On`, `Off`, `Snoozed`, `Expired`, signature currency, and explicit unknown future values. Unknown activity or signature evidence stays indeterminate and notable; it is never strengthened into active, inactive, current or stale. | Open Windows Security or the product's own console. The API is supported on Windows desktop clients, not Windows Server; provider failure is reported as unavailable, distinct from a successful zero-product result. |

The default **Overview** intentionally runs the balanced, lower-noise set:
persistence, camera/microphone, connections, DNS, network settings, remote access, extensions, hosts, certificates,
input-path drivers, code integrity and hijack exposure. Large process, module and
firewall inventories remain explicit checks in the dashboard and CLI.

`hijack` is in that set and writes nothing: it asks Windows (`AccessCheck`) whether the current
user without elevation could create a file - or, for an absent machine `PATH` entry, a folder at
its nearest existing parent - and never creates one to find out. A user who could first give
themselves that right counts too: one who owns the directory, may change its permissions
(`WRITE_DAC`) or may take ownership (`WRITE_OWNER`), unless an `OWNER RIGHTS` entry limits what the
owner holds. A directory whose mandatory label is above Medium refuses a standard user's writes
whatever its ACL says, and counts as not writable. Where no non-elevated token exists (SYSTEM, a
service account, UAC disabled) it reads the ACL, owner and label for the well-known unprivileged
groups instead, which does not see a grant to one named user, and the report says so.

## Verdict model

Persistence results deliberately separate file discovery from signature checking:

- `FileMissing`: WinSight normalized the command to the path Windows would load,
  but no file exists there. The signature was **not checked**. This commonly means
  an orphaned registration and is not proof of an active infection. A target that
  exists but is not an ordinary file is not `FileMissing`: it could not be verified.
  A Store app execution alias (the Run value of Microsoft Teams starts one) is read
  in place without being followed; the program it names is checked, and its signature
  verified, only when it lies inside the folder Windows reports for the alias's package.
  Otherwise the entry stays unverified.
- An Active Setup command that names no program (a switch such as `/UserInstall`,
  or a bare name found neither in the Windows folders nor on %PATH%) is listed as
  naming no program, and is not counted as unverified.
- `AccessDenied`: the target could not be inspected because Windows denied or
  prevented access. The signature was **not checked**.
- `SignatureValid`: Windows validated the embedded or catalog signature. When the
  embedded signer's chain cannot be built, a signed catalog covering the same file
  settles it; it never overrules a changed file or a revoked or distrusted certificate.
- `Unsigned`: verification completed and Windows reported `NotSigned`.
- `InvalidSignature`: Windows reported an invalid/untrusted signature, including
  hash mismatch, explicit distrust or `UnknownError`.
- `VerificationError`: the command could not be resolved or verification could not
  complete, including unsupported/incompatible file formats. WinSight never converts
  this into a fabricated unsigned verdict.

The lower-level JSON `signature` field is null when no check was possible, while
`signatureChecked` says so explicitly. Persistence consumers should use `status`,
`fileStatus`, `image`, `expectedImage`, `signatureChecked` and `signature` together.
VirusTotal is attempted only for a present, flagged image because an absent file has
no bytes to hash.

### A valid signature does not clear the command line

The verdicts above are all facts about a **file**, and that model is blind by construction to the
technique that dominates Windows persistence today: the file is genuinely Microsoft's and genuinely
signed, and the payload is in the arguments. A Run key holding
`rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";eval(…)` resolves to
`C:\Windows\System32\rundll32.exe` and verifies as `SignatureValid`.

Such an entry is now flagged, and carries `commandLineConcern` beside its unchanged `status`. Both
halves are reported together, because "signature valid" on its own reads as an all-clear on exactly
the entries the check exists to catch.

**The gate is the interpreter, not the pattern.** Ordinary software passes profile paths and URLs on
its command line constantly; what is not ordinary is a program whose whole purpose is to execute
what it is handed being pointed at a per-user location, at the network, or at an encoded body. Both
halves must hold. Measured on a real desktop: 4 351 autostart items, 15 of which resolve to one of
the interpreters, and **zero findings** — the intended shape on a healthy machine, which is why the
rule has tests that make it fire against synthetic entries instead.

**Known limits, stated rather than implied.** Hidden-window and no-profile switches (`-w hidden`,
`-nop`) are deliberately not sufficient on their own: legitimate deployment tooling uses them
constantly. An interpreter handed a payload that is neither remote, per-user nor encoded — a planted
DLL under `Program Files`, say — is not visible here; that is the writability question the `hijack`
scanner answers. The rule reads the command line as recorded, so a payload assembled at runtime is
out of reach of static analysis.

Scheduled tasks previously reported the `<Command>` of an Exec action and discarded its
`<Arguments>`, which reduced every interpreter-based task to a bare, signed, unremarkable binary.
Measured on the same desktop, **58 of 81** scheduled-task entries carry arguments; none of them was
visible before. The surface most used for modern persistence was reporting the least evidence.

### Example: orphaned WinSetupMon driver registration

Microsoft includes `WinSetupMon.sys` in
[Windows Setup/Safe OS dynamic updates](https://support.microsoft.com/en-gb/topic/kb5074111-safe-os-dynamic-update-for-windows-11-versions-24h2-and-25h2-january-29-2026-7d2ab6bf-c62d-467e-a1cb-240bf5ef96ac).
Some
machines retain `HKLM\SYSTEM\CurrentControlSet\Services\WinSetupMon` after the
driver file has been removed. For an `ImagePath` such as
`system32\DRIVERS\WinSetupMon.sys`, WinSight normalizes the expected target to
`%SystemRoot%\System32\drivers\WinSetupMon.sys`.

If that target is absent, the result is `FileMissing` and “signature not checked”,
not `Unsigned`. If it exists, the actual bytes are checked normally; a valid
Microsoft signature is strong benign evidence, while an unsigned, invalid or
hash-mismatched same-name file needs investigation. Do not delete the service solely
because it is orphaned: confirm Windows Update/Setup state and keep a recovery path.

Raw paths, process names, command lines and other forensic evidence are preserved
verbatim even when the interface is translated.

The CLI and dashboard preserve that forensic evidence. MCP is intentionally more
conservative because an AI client may forward results to a model provider: it starts
summary-only, bounds item output, redacts user-profile paths and omits command fields
unless the user enabled the separate sensitive-evidence gate. MCP scans also disable
VirusTotal regardless of the CLI/dashboard opt-in key.

## Important limits

- WinSight does not claim to be antivirus or EDR and does not guarantee detection
  of malware, kernel rootkits, memory-only implants or every persistence technique.
- Access-controlled, protected, exited or cross-architecture processes can prevent
  some module/process evidence from being read; those results are skipped, not
  guessed.
- DNS cache data is historical visibility and does not by itself attribute every
  query to a process. Live DNS ETW needs elevation. Its caller-delivery queue is bounded; native
  ETW loss, queue overflow and cancellation backlog are reported as incomplete coverage rather than
  silently omitted.
- Browser extensions are read in the Chromium and Firefox families listed above. Another browser, and a
  portable copy whose profile is somewhere else, are not found.
- **Certificate revocation is checked against the local cache only.** WinSight promises that the
  optional VirusTotal lookup is its only outbound connection, so `WinVerifyTrust` runs with
  `WTD_CACHE_ONLY_URL_RETRIEVAL`: a certificate Windows has already learned is revoked is reported
  as untrusted, and one whose CRL or OCSP response was never fetched is reported as trusted with the
  revocation state undetermined rather than being downgraded.
- **Autostart surfaces not yet enumerated**, named rather than left implicit: Winsock LSP catalog
  entries (the DLL path sits inside a packed binary blob), shell extension handlers,
  `Winlogon\Notify` (which modern Windows no longer executes), BITS jobs, shim databases,
  `Session Manager\SetupExecute` (the sibling of the `BootExecute` value that is read) and `App Paths`.
- **Other users' environment is not used to resolve their entries.** An entry read from another
  logged-on account's hive or Startup folder is resolved with the scanning account's environment, so
  `%LOCALAPPDATA%` and friends expand to the wrong profile and such an entry can read as
  `FileMissing`. A bare module name registered under a 32-bit view is not looked for in
  `SysWOW64`, where a 32-bit process would load it.
- **An unelevated connection scan names Windows services through an undocumented kernel query.** Windows
  refuses a handle to `svchost.exe` or `MsMpEng.exe`, so their path is read by process id with
  `NtQuerySystemInformation` (class 88) and their signature is checked like any other. The path is dropped
  if the process id changed owner meanwhile, or if the image is not on a local volume with a drive letter.
  If the query fails or the signature cannot be checked, an external connection stays notable.
- **A relocated hosts database is followed only to a local path.** When
  `Tcpip\Parameters\DataBasePath` moves the file Windows uses, the relocation is reported and the
  hosts file is read from the new directory. A share, a relative path or a variable other than
  `%SystemRoot%`/`%windir%` is reported as relocated but not read.
- **Camera and microphone evidence is what Windows records and what is capturing now.** History is
  the consent store, which Windows 11 builds 26200 and 26300 stopped writing with the October 2026
  cumulative updates; a live use it missed raises "Windows consent store not kept". What is capturing
  now comes from the Core Audio sessions of the capture devices (microphone) and the Media Foundation
  camera activity monitor. A one-shot `av` waits up to 1.5 s for that monitor's first report, which names a
  camera already streaming and its process; with no camera in use none arrives. The 1.5 s is a measured
  heuristic, not a guarantee: a report later than that is missed by a one-shot `av`, though `av --watch`
  and the dashboard see it. A report of a camera held but not streaming is given another 250 ms, because a
  camera being started is reported that way first. A camera that no longer exists is not in use, even when
  Windows sends no closing report and the app stays open. A device already in use when `av --watch` or the
  dashboard starts is announced from the live sources as a use in progress. A camera use is named after the
  process that was capturing when the report arrived, bound to its start time: if that process has gone
  and its pid belongs to another, the use is dropped; if its identity cannot be confirmed, it is shown as
  an unidentified process. What has been checked by hand is in
  [the live detection matrix](validation/AV_LIVE_MATRIX.md). Capture that
  bypasses the audio engine or the camera frame server (a driver, a kernel-mode client) is not seen. Only class-level keyboard/mouse filter drivers are read, not per-device `Enum`
  instance filters or the HID class.
- **Network usage is what Windows recorded, not a capture.** It holds totals per application, without
  addresses or content, for up to 60 days. Traffic through a VPN is counted twice, for the application
  and for the VPN program. Some traffic has no application in this history and is listed as such. A volume proves nothing by itself, so nothing is
  flagged and the exit code does not change.
- **A first network use is announced, not blocked**, about a minute or two later. The list of known
  applications is a file of the user: a program running as that user can add itself to it. What already used
  the network when the switch is turned on is taken as known. A signed application that loads somebody
  else's code is still the same application, and so is a script run by an interpreter that is already known.
- **Network settings are what the registry says.** DNS set inside a browser, a VPN or a filter driver is not
  there. A DNS server or a remote proxy is listed but never judged: no list says which ones are good. Only the
  current user's proxy is read. The program behind a local proxy is the one listening at that moment.
- **Remote access is what is set up and what runs, not what can be reached.** Settings come from the registry,
  the members of the Remote Desktop Users group from the local accounts, and whether WinRM and the OpenSSH
  server run now from the service manager, read only. No connection is tried: every row says
  `reachability: notMeasured`, and a firewall rule can block a way in that is on.
  - `state` is now: `on`, `off` or `unknown`. A service is on only when the service manager says it runs; one
    that is starting, stopping or paused is unknown.
  - `configured` is what Windows will do by itself: `on`, `onDemand` (started by hand), `off` (disabled, or not
    installed) or `unknown`. A row that is off and configured on says it starts with Windows.
  - `coverage: partial` says that something was refused. Without administrator rights Windows hides the WinRM
    listeners, so WinRM set to start with Windows is then shown as not checked. A key Windows refused is
    `not readable`, never its default value.
  - Rights granted to other accounts by the "Allow log on through Remote Desktop Services" policy are not read,
    nor are the members of a domain group in that group. A program of its own (a remote-control tool) is not one
    of these four.
  - `changes` and `diff` compare what is set up. A service that started or stopped is not a change: it would be
    one at every restart of Windows.
- **A comparison is only as good as its reference.** The reference is a file of the user, so a program
  running as that user can rewrite it and make its own traces look old. Keep a `--json` report elsewhere
  and use `winsight diff` when that matters. An elevated and an unelevated scan do not read the same
  things: a check that was not read completely is said to be so. Fields that move by themselves, such as
  pids and peers, are not compared, and a signature that could not be checked contradicts nothing.
- **A use left open before Windows last started is not called live.** An app that is killed never
  records its stop. Such a use is listed as unverified (`startedBeforeBoot`) instead of "in use now".
- **The camera/microphone timeline is what the dashboard recorded.** It is rebuilt from the alert journal,
  which is written only while the dashboard runs, so a start or an end can be missing and is then said to
  be. The journal keeps 500 entries; when it is full, camera/microphone entries beyond 200 go first,
  then network entries beyond 100, so they cannot evict the other detections.
- **A Store app's name is not proof of what it is.** Its publisher chooses it, so the package family is
  always shown beside it. Process names in an alert are candidates running at that moment: when several
  match, all are listed and none is singled out.
- **WMI `__EventFilter` and `__FilterToConsumerBinding` are read for coverage but not reported as
  entries.** Neither names an image, and every entry in a persistence report is graded by the image
  model, so reporting them would flag the filter Windows itself ships on every machine. Consumers -
  the side that actually runs something - are reported in full.
- **A per-user COM class that copies the machine's registration is not reported.** When
  `HKCU\Software\Classes\CLSID` names the same server as `HKLM` for the same class and view, the
  per-user copy changes nothing COM loads; on the audit machine that was 3,842 of 3,896 per-user
  classes, and dropping them took the persistence report from 4,541 to 698 entries. A per-user value
  that sends a machine class to *another* server is the COM hijack itself (T1546.015): it is
  reported with `overridesMachineClass` and flagged even when validly signed, unless the signer is
  Microsoft. A per-user class the machine does not register at all is still reported, unflagged,
  because a phantom class that something references is a hijack too.
- **A COM-handler scheduled task whose CLSID resolves to no file is counted, not reported.** Windows
  ships such tasks; reporting the bare GUID would flag them everywhere. They appear in the
  unreadable-locations count instead.
- **The copies Windows makes of a per-user service are one service.** At each sign-in Windows copies services
  such as `cbdhsvc` under a new name (`cbdhsvc_a2ba2`). Guardian, `changes` and `diff` treat such a copy as the
  service it copies. The scan still lists it under its own name, with `userServiceTemplate`. This applies only to
  a copy that Windows marks as one, that runs the same command and that holds no value or subkey beyond those
  Windows writes. Any other service with such a name is announced.
- **Without administrator rights, the list of scheduled tasks is partial.** The Task Scheduler leaves out
  the tasks the account may not read, without saying so. An unelevated scan therefore always counts
  scheduled tasks as partly unreadable, and Guardian does not take a task missing from it as removed. A
  task removed and registered again unchanged is announced again only if an elevated scan saw it missing.
- **The ransomware burst heuristic has no process attribution and no allowlist.** It counts
  distinct files touched in a sliding window - twelve in three seconds - so a deliberate bulk
  operation by the operator (emptying a folder, a batch rename, a large archive extraction, a
  cloud-sync client reconciling a redirected folder) can reach the threshold. It cannot tell who
  is doing the touching, because the burst detector is a pure function over file events and process
  attribution needs an elevated kernel trace. A touched decoy, which is the high-confidence signal,
  has no such ambiguity. Both the threshold and the window are constructor parameters, but nothing
  in the UI exposes them yet.
- **Per-user registry hives are read only for accounts that are logged on.** A profile whose
  `NTUSER.DAT` is not loaded is counted as a location this scan could not read; loading it is a
  privileged, machine-modifying act a read-only tool will not perform.
- Defender Firewall inventory is read-only. The separate opt-in LocalSystem service can
  enforce stored per-application outbound policies only through authenticated IPC and an
  explicit elevated transition. Direct WFP mutation aliases are disabled. Desired mode is
  not runtime proof: the dashboard reports filtering only from the service's effective
  `Active` state. Native SCM, IPC, DACL and WFP behavior remains unqualified until the
  isolated-VM protocol passes.
- Real-time persistence blocking and ransomware interception require a separately
  signed and safety-reviewed driver and are not shipped. WinSight's own ransomware
  feature therefore detects, alerts and offers to suspend or end a program, but does not block. It
  does, however, **report**
  whether Windows' separate ransomware control - Microsoft Defender **Controlled Folder
  Access** - configured and operational posture can be read. Controlled Folder Access is
  independent from Core isolation, Memory integrity and Secure Boot: one being enabled says
  nothing about the others. The `integrity` check uses
  Defender WMI (unelevated) and distinguishes Disabled, Audit, block/audit disk-modification-only,
  and a fully observed Enabled posture. The latter requires Defender `AMRunningMode=Normal`,
  antivirus enabled and real-time protection enabled. Every operating mode Defender documents -
  `Normal`, `Passive`, `Passive Mode`, `SxS Passive Mode`, `EDR Block Mode` and `Not running` - counts
  as a successful read; `Not running` reports as **Defender not running** rather than as a configured
  mode, because Controlled Folder Access is a Defender feature and no configured value protects
  anything while the antivirus is stopped. Only genuinely missing or undocumented provider/runtime
  evidence remains a notable unavailable result.

  **This verdict is reported beside the machine's real antivirus, never alone.** Controlled Folder
  Access is a Microsoft Defender feature, so on a machine protected by another vendor it is legitimately
  inactive. Reporting only "the ransomware shield is not protecting you" would be accurate and would
  leave a false impression, so the `integrity` scan also reads Windows Security Center and, when another
  antivirus reports both `On` **and** `UpToDate`, the CFA line names it and says this can be a normal
  third-party configuration rather than a fault - while pointing out that WinSight cannot read that
  product's own ransomware protection and the operator should confirm it is on. An `On` product whose
  signatures are `Unknown` or `OutOfDate` is notable and never receives that reassurance. The antivirus
  inventory uses Microsoft's documented
  Windows Security Center COM product interface, queries only the antivirus provider, preserves raw
  activity/signature values, bounds and neutralizes vendor-controlled names, and treats unknown
  evidence as indeterminate. WinSight only reads and reports this setting; it never enables,
  disables or otherwise configures Controlled Folder Access - the operator changes it in Windows.
- VirusTotal is opt-in and user-keyed. WinSight enforces Community ceilings across
  its processes (4/rolling minute, 500/UTC day, 15,500/UTC month), never retries a
  quota response, and documents that Community access is non-commercial. Sending a
  hash to a third party has privacy implications and is never enabled automatically.

These limits are product boundaries, not hidden failures. The changelog records
coverage changes and false-positive fixes release by release.

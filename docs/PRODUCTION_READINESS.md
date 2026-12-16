# Production readiness

**This page is the authoritative statement of what each release is qualified for.** The audit
(`AUDIT.md`), the roadmap, the design notes and the dated records under `validation/` keep their
historical scope; where they disagree with the table below, the table is current.

**Published result, 2026-12-15.** The [published v0.17.1 x64 files](validation/2026-12-15-v0.17.1-x64-published-qualification.md) passed
the full campaign: 32/32 single-VM checks, 7/7 control and 5/5 observer network checks, and
12/12 provenance checks for each run. The in-place upgrade passed from published v0.17.0 and, in a
second full campaign, from published v0.16.5. Native Arm64 packaging and installer tests alone
do not establish privileged runtime coverage.

**Local x64 rehearsal, 2026-12-15.** A diagnostic build of `0ffbd09` with the test
harness from `7c53038` passed 32/32 single-VM checks, including MCP shutdown, upgrade
from published v0.16.5 and a live Guardian alert on a full disk. After space was freed
and the dashboard restarted, journalling resumed. The paired network check passed
7/7 control and 5/5 observer checks. Both evidence sets passed 12/12 provenance checks.
This build still carried version 0.17.0. The results apply only to those local files.

**Published result, 2026-12-13.** The [published v0.17.0 x64 files](validation/2026-12-13-v0.17.0-x64-published-qualification.md) failed three checks. Fresh installation passed. The in-place upgrade from v0.16.5 did not complete, for a reason that was not identified. From v0.16.5, upgrade directly to v0.17.1: that upgrade passed on the published files on 2026-12-15.

Earlier corrections, recovery decisions and qualification limits are tracked in the
[October 5 regression record](validation/2026-10-05-readiness-regressions.md), with the original
[October 3 audit matrix](validation/2026-10-03-readiness-remediation.md) and
[October 4 operator evidence](validation/2026-10-04-readiness-operator.md). The published v0.16.2
x64 assets passed every gate, network gate included, on 2026-12-10. Before that, the v0.16.2 code
without E3 passed the single-VM campaign and the disk-full gate on its CI artifact on 2026-12-09, and the
v0.16.1 product code passed every gate on 2026-12-07 on a local unsigned build; see the first rows below. The corrected
candidate `f2d4ef7` (PR #167) had passed exact-head CI and the full x64 Hyper-V campaign from a
newly authenticated protected harness installation on 2026-11-14. The
records below retain their historical scope. Evidence is candidate-bound: a successful result for one commit or package
does not qualify different executable bytes, and a local rehearsal does not qualify a published
release.

| Target | Verdict |
|---|---|
| **x64, v0.17.1 (published)** | **Qualified byte for byte on the published release assets on 2026-12-15: all 32 single-VM gates passed.** They include gates 05, 16 and 19, which failed on v0.17.0: the MCP server exits when its input closes, published v0.17.0 and v0.16.5 both upgrade in place (573 files, content identical to a fresh install), and Guardian shows a live arrival on a full disk. The network gate passed 7/7 control and 5/5 observer checks. Build provenance and the SBOM attestation were verified before staging, and every run passed 12/12 provenance checks, unelevated. Not covered: upgrades from other versions, privileged Arm64 operation, physical camera and microphone detection. Distribution remains unsigned. See the [record](validation/2026-12-15-v0.17.1-x64-published-qualification.md). |
| **x64, v0.17.0 (published)** | **Failed qualification on 2026-12-13.** 29/32 single-VM gates passed. Gate 05 hit an incompatible PowerShell cleanup call after an MCP shutdown timeout. Gate 16 stopped with installer exit code 5 during upgrade from v0.16.5. Gate 19 found no decision window on a full disk. Gate 21 now passes. Network checks passed (7/7 control, 5/5 observer), as did provenance (12/12 per run). See the [record](validation/2026-12-13-v0.17.0-x64-published-qualification.md). |
| **x64, v0.16.5** | **Not yet qualified on its own bytes.** It is v0.16.4 with the dashboard's exit fixed (camera monitor stopped in the right COM apartment, every exit step run) and `sc.exe` in WinSight's own messages. The Hyper-V campaign has not run on its published artifacts. Gates 01, 19, 21 and 99 passed on 2026-12-12 on a local unsigned x64 build of `38148cc` (pull request 214): other bytes, and gate 19 failed again on published v0.17.0, so only the exit fix (gate 21) is confirmed. |
| **x64, v0.16.4 (published)** | **Failed qualification on the published release assets on 2026-12-11: 30 of 32 single-VM gates.** Gate 21 (the dashboard's tray Exit left its ETW attribution session running) and gate 19 (Guardian on a full disk raised no window for a live arrival) failed; the network gate passed (7/7 control, 5/5 observer) and provenance passed 12/12 for each run. See `validation/2026-12-12-v0.16.4-x64-published-qualification.md`. |
| **x64, v0.16.3** | **Tagged, never published.** Its release stopped at the attestation step; its contents ship in v0.16.4. |
| **x64, v0.16.2 (published)** | **Qualified byte for byte on the published release assets on 2026-12-10: all 32 distinct gates passed.** The single-VM campaign passed 32/32, including upgrade in place from published v0.16.1 (569 files, content identical to a fresh install), the all-users service, Cloud Files and gate 19 (Guardian on a full disk). The network gate passed 7/7 control and 5/5 observer checks. Build provenance and the SBOM attestation were verified before staging, and both runs passed 12/12 provenance checks, unelevated. This covers WS-53, RB-02 and E3. Camera and microphone use on Windows 11 26200/26300 remains undetected by `av` in this version. See the [record](validation/2026-12-11-v0.16.2-x64-published-qualification.md). |
| **x64, v0.16.2 code on `80fefce`** | **WS-53 and RB-02 qualified on the CI-built x64 artifact of `80fefce` on 2026-12-09: all 31 single-VM gates passed, including upgrade in place from published v0.16.1 (569 files, content identical to a fresh install), the all-users service and Cloud Files.** The new gate 19 then passed on the same bytes: Guardian on a full disk reports itself partial, still shows a new arrival, keeps it out of the baseline until it is delivered, and delivers it exactly once once space comes back. Its first run failed in the harness (`diskpart` refused 512-byte clusters on a 4 KiB-sector `.vhdx`); harness `3edf572` fixed it. Both runs passed 12/12 provenance checks, unelevated. E3 (Remote Desktop Users) was covered by CI only and the network gate was not run; the published bytes were qualified afterwards (row above). See the [record](validation/2026-12-10-v0.16.2-x64-qualification-80fefce.md). |
| **x64, v0.16.1** | **Product code qualified on a local unsigned x64 build of `006503a` on 2026-12-07: all 32 distinct gates passed.** It corrects false positives of v0.16.0 (catalog-signed files, .NET native images, Store app execution aliases, browser extensions from a store, Active Setup, legacy Windows roots). The full campaign passed 30/31 gates, including upgrade from published v0.16.0, the all-users service and Cloud Files. Gate 33 failed in the harness: its lookup did not scroll the dashboard's virtualized tool list. Harness `9ab689c` fixed it, and gates 01, 30-33 and 99 then passed on the same bytes. The network gate passed 7/7 control and 5/5 observer checks. Each of the three runs passed 12/12 provenance and protection checks, unelevated. The CI-built release binaries are not qualified byte for byte. See the [candidate-bound record](validation/2026-12-07-v0.16.1-x64-qualification-006503a.md). |
| **x64, v0.16.0** | **Not yet qualified on its own bytes.** It adds read-only checks (network usage, changes, network settings, remote access, Firefox extensions, nine autostart surfaces), report export and dashboard network alerts to v0.15.0. No firewall service, firewall, response or installer file changed. CI covers build, tests, packaging and installer; the Hyper-V campaign has to run on the published artifacts. |
| **x64, v0.15.0** | **Not yet qualified on its own bytes.** It contains the PR #167 code qualified below, then .NET 10.0.15 servicing, dependency updates, the VirusTotal quota lock fix and the camera/microphone and connection-report changes. CI covers build, tests, packaging and installer; the Hyper-V campaign has to run on the published artifacts. |
| **x64, PR #167 `f2d4ef7`** | **The unchanged x64 CI artifact of exact head `f2d4ef7` (CI run 43609904605, all jobs and CodeQL green) passed the x64 Hyper-V campaign on 2026-11-14:** 31/31 non-network gates, including upgrade from published v0.14.2, and the separate two-VM network gate 36 (7/7 control checks, 5/5 target observer) with automatic disposable credentials. Both runs passed 12/12 provenance/protection checks from the protected verifier, unelevated, after the owner authenticated the launcher before elevated installation. See the [candidate-bound record](validation/2026-11-14-pr167-x64-qualification-f2d4ef7.md). Still open: Arm64 privileged runtime, real disk-full/UI-delivery/crash trials, pre-launch substitution trial, session isolation and 168-hour load/soak. Distribution remains unsigned. |
| **x64, v0.14.2** | **Exact published bytes passed the x64 Hyper-V campaign on 2026-09-28:** 31 non-network gates, the separate two-VM network gate (10/10 checks), and a targeted Cloud Files repeat. All four runs passed 12/12 provenance/protection checks from the protected verifier, unelevated. The operator authenticated the launcher before elevated protected installation. See the [candidate-bound record](validation/2026-09-28-v0.14.2-x64-qualification.md). This is not blanket production certification: a disposable-VM pre-launch substitution trial, Guardian disk-full/UI fault recovery, architecture/session coverage and load/soak remain open. Distribution remains unsigned; no Authenticode acceptance is implied. |
| **x64, v0.14.0** | **Product code exercised in local x64 VM rehearsals; neither the release binaries nor the elevated harness startup were independently provenance-qualified.** The rebuilt harness (RA-01) ran local unsigned candidates ([record](validation/2026-09-26-x64-qualification-fe953fe.md)): 32 gates without a failure, gate 17 with every download request attributed to its process, gate 36 10/10. Its post-run verifier passed, but RB-01 in `AUDIT.md` §4.4 shows that it does not authenticate the user-writable entry point before elevation. The published binaries are the CI build of that code but for one notice's severity (WS-86), a notice never emitted in those runs. They are attested and, as an accepted distribution limitation, unsigned. Commit hashes cited before 2026-09-24 predate a history rewrite that removed local paths; `docs/AUDIT.md` §17.3 maps them to the published ones. |
| **x64, v0.13.0 and older** | **Superseded.** They carry defects fixed in v0.14.0 (`docs/AUDIT.md`), among them WS-74: from v0.12.0 the interpreter triage never classified the genuine Windows interpreters. |
| **Arm64 (native)** | **Not fully qualified** - native build, tests, packaging and installer run only in GitHub's native Arm64 CI; privileged WFP/SCM/trust/IPC/session behavior still needs an isolated Arm64 VM |
| **x64 on Arm64** | **Not qualified** - emulated application identity and privileged runtime behavior need Arm64 hardware |

## Local x64 candidates `fe953fe` and `711ded0` (2026-09-25/26)

Built with `Build-Release.ps1 -DisableSignature -Architectures x64` before the version bump (so the artifacts are named and versioned 0.13.0), staged and run by the rebuilt harness, whose post-run manifests passed 11/11 checks. `head-fe953fe` passed every gate but 36 (32 gates, 0 failures); `gate17-711ded0` passed gate 17 with the corrected Cloud Files measurement; `net-711ded0b` passed gate 36 from the control VM (10/10). Exact artifact hashes, method and limits: [`validation/2026-09-26-x64-qualification-fe953fe.md`](validation/2026-09-26-x64-qualification-fe953fe.md); every run, including the lost ones: [`AUDIT.md` §17.4](AUDIT.md).

What it is not: a CI build, signed, the release's own bytes, or Arm64, soak and multi-user coverage.
The 11/11 post-run checks do not establish provenance of the elevated entry point (RB-01); this is
functional rehearsal evidence pending a trusted launcher and an operator-led rerun.

## Local x64 candidate `259056b` (2026-09-23)

Built with `Build-Release.ps1 -DisableSignature -Architectures x64` from branch
`audit/security-hardening-2026-09` at `259056b19317429615d6cb9414a019827777530d` (product-equivalent
to `631c4dc`), and qualified on Hyper-V by autonomous passes: 30 automatic gates in pass
`hv-run4-all-259056b` and the network-logon IPC gate from a second VM in `hv-network1` (10/10).
Method and per-gate results: [`AUDIT.md` §17.2](AUDIT.md).

| Artifact | SHA-256 |
|---|---|
| `winsight-v0.13.0-win-x64-setup.exe` | `C9684A4566B2F7FCE17C90455BC70197F46F925BBB43DBF8FEEE5D25955F3F31` |
| `winsight-v0.13.0-win-x64.zip` | `54805DF17FBF1EBE72F0C35EE3CA94782F6FDC308B430EB3A4DBE73585835082` |
| `winsight-v0.13.0-win-x64.spdx.json` | `62DDA9474568CB467689EE06F7F7C074A2A3D21628137EB3C4F51DF9A5A0BF78` |

What this is: functional evidence that those exact bytes behave as the gates require. What it is
not:

- **Provenance-attested.** The host harness that staged the candidate, ran the passes and sealed the
  evidence kept its scripts, the staged candidate and the evidence in folders any authenticated user
  could modify (RA-01). The hashes prove the evidence is internally consistent, not that no one
  altered a script before a run or a result after it. The passes are rerun once the harness is
  administrators-only and bound to a reviewed commit.
- **A release.** Not built by CI, not attested, not signed; the published v0.13.0 is a different
  build and is not qualified by it.
- **The current branch.** RA-02 (compiled-in name read through the acquired handle), RA-03
  (coverage-gain notices), RA-04 (side-by-side resolution bound to the manifest), RA-05 (uninstall
  stops when the firewall service cannot be removed), WS-74, WS-75 (a directory a standard user
  owns, or may re-permission, now counts as writable by them) and WS-76 (a mandatory label above
  Medium now counts as refusing that user) changed product code after it.
- **Arm64, soak, multi-user.** Separate gates, not run (see the table above).

Authenticode is an accepted distribution limitation and is not counted as a blocker here. Public
binaries remain deliberately unsigned and Windows therefore cannot establish a publisher identity.

The historical records below remain evidence of their named checks on their exact artifacts. They
do not cover the newly identified regressions and must not be read as a current blanket assurance
for the published release or the working tree. Local regression tests are necessary, but cannot
replace installer, privilege-boundary, ETW lifecycle and native-architecture runtime qualification.
The findings, corrections and local verification are recorded in
[`validation/2026-09-14-security-corrections.md`](validation/2026-09-14-security-corrections.md) and
[`validation/2026-09-14-guardian-av-msix-ransomware-hardening.md`](validation/2026-09-14-guardian-av-msix-ransomware-hardening.md).

## Historically qualified v0.12.0 x64 candidate

The qualified candidate was versioned v0.12.0 because it replaced the public `--json` bare array
with a versioned envelope and contained a substantial security and detection delta. Reusing the
already published v0.11.6 version for different bytes and an incompatible contract would have been
misleading. The working tree has since advanced to v0.13.0; that does not alter the candidate-bound
v0.12.0 evidence below.

Exact candidate `dbaded1feac9803d4fa3ffd122036b176ab6d47c` from CI run `33416259797`
passed the complete native-x64 VM campaign. The campaign covered the installer twice from clean S0,
WFP/SCM 35/35, trust 13/13, local IPC 7/7, real second-VM Network Logon 7/7 plus observer 3/3,
dashboard and service ETW orphan recovery, DNS Ctrl+C, HTTPS connectivity, immutable candidate
files, and final cleanup. CodeQL `33416257089` also passed. The candidate statement recorded at
that time was:

```text
production_ready=true
```

The exact artifact hashes and the validation-harness correction discovered by the real Network
Logon gate are recorded in
[`validation/2026-09-01-x64-qualification-dbaded1.md`](validation/2026-09-01-x64-qualification-dbaded1.md).
This statement qualifies the named CI candidate. It does not pre-qualify differently hashed release
assets or privileged Arm64 behavior.

## Published v0.12.0 verification

Release workflow `33497585184` passed and published tag `v0.12.0` from main commit
`b1c46eef53dbdc33d8da5498c6fae3a74bcad027`. All six downloaded artifacts matched their published
SHA-256 files. SLSA provenance and SPDX 2.2 attestation verification passed for both ZIPs and both
installers. Extracted x64 and Arm64 executables had their expected PE identities, and the downloaded
x64 setup passed installation, exact version, MCP, EN/FR/ES dashboard smoke, uninstall and
no-residue checks in the native Windows 11 VM. The exact hashes and method are recorded in
[`validation/2026-09-01-v0.12.0-published-release.md`](validation/2026-09-01-v0.12.0-published-release.md).

## Last fully qualified x64 runtime baseline

The exact runtime candidate is commit
`8486155b5d09b57e424c513863b0b15498e4a472`. It was built locally as v0.11.6, protected by exact
SHA-256 values, and exercised on a native-x64 Windows 11 VM with a separate isolated control VM.

The campaign passed:

- native x64 PE checks, installer install/uninstall, MCP stdio and EN/FR/ES dashboard smoke;
- WFP contract 26/26 and its expected one-failure negative control;
- pre-arm cleanup 17/17 and full WFP/SCM transition 35/35;
- hostile path/ACL/TOCTOU trust boundary 13/13 with no skip;
- elevated/restricted local IPC 7/7;
- real remote Network Logon IPC 7/7 plus independent target observer 3/3;
- ETW lifecycle 19/19: collision safety, tray semantics, forced-kill orphan recovery, DNS Ctrl+C,
  SCM automatic recovery, final zero sessions and zero `.NET Runtime` crash events;
- final candidate immutability, AuditOnly state, empty WFP namespace and HTTPS connectivity.

The Network Logon leg used a temporary account over WinRM HTTPS on a host-only network scoped to the
two VM addresses. The real token contained `S-1-5-2` (Network), excluded `S-1-5-4` (Interactive),
received `ServiceUnavailable`, performed no mutation, and left the observed service PID/path intact.
The temporary secret is not retained.

The full record, including artifact and evidence hashes, is
[`validation/2026-08-23-x64-qualification-8486155.md`](validation/2026-08-23-x64-qualification-8486155.md).

## Exact UI/package successor qualification

Commit `3912d675dc0917a57c8c05e0bd9c4a2adaa5463b` changes dashboard layout, localization and
VirusTotal settings behavior on top of the already qualified privileged runtime. Its exact x64 ZIP
and dashboard executable were exercised on the same native-x64 Windows 11 VM. EN, FR and ES smoke
tests exited successfully; the French settings dialog remained within its minimum supported width,
presented four equal-width buttons in a 2-by-2 grid, and the local-analysis badge was centred.
The VM also returned the expected, independent Windows-security readings for Memory integrity,
Secure Boot, antivirus and Controlled Folder Access.

The exact candidate passed 1,964 serial Release tests, strict formatting, dependency-vulnerability
audit, release build, installer lifecycle, MCP contract and local EN/FR/ES smoke. The complete record
and hashes are in
[`validation/2026-08-25-ui-windows-posture-3912d67.md`](validation/2026-08-25-ui-windows-posture-3912d67.md).

The post-`8486155` delta also includes validation tooling, tests, CI runner selection and
documentation. The ETW module retries only the observed transient Windows `0x800705AA` result, at
most eight times with a fixed 250 ms delay; every other nonzero result and exhausted retry remains
fail-closed. The WFP contract harness has coherent bounded process/test budgets and terminates a
timed-out PowerShell process tree instead of leaking it into sibling tests.

This distinction prevents the UI/package run from being misrepresented as a repeat of privileged
WFP/SCM qualification. Successor commit
`eed27a173dd70458b816f7f0142a56a9aa15af15` passed CI run `32664937545` across Windows 2022,
Windows 2025 and native ARM64, including both installer packages. CodeQL run `32664935397` passed its
C# and Actions analyses. Dashboard/package successor `8230aa91c3a26e08967124cf3a1a47028a2e2df6`
passed CI run `32789592412` across Windows 2022, Windows 2025 and native ARM64, including both
installer packages. CodeQL run `32789591166` passed its C# and Actions analyses.

## Remaining gates

- independent human EN/FR/ES presentation review remains recommended; the project owner has reviewed
  the French flow interactively, while EN/ES have automated layout/resource and smoke coverage;
- native Arm64 privileged WFP/SCM/trust/IPC/session qualification when suitable hardware is available;
- x64-on-Arm64 application-identity qualification when suitable hardware is available;
- the signed Authenticode path if and when a publisher certificate is configured.

Branch protection still requires green CI on the final merge state. The Arm64-specific hardware
items gate Arm64 privileged-runtime claims, not CI-built native Arm64 artifacts or the already
executed x64 security/runtime result. The absence of a certificate is explicitly accepted for now
but must remain visible to users.

## Historical evidence

Earlier candidate-bound records remain under [`validation/`](validation/README.md). Records predating
the current `dbaded1` campaign are useful regression history but do not qualify v0.12.0. The invalid
early 18/18 transcript remains marked as superseded and is not evidence.

## Authenticode policy

SignPath Foundation declined the free application on 2026-07-29 because public adoption signals
were insufficient. Repository policy is therefore deliberately `REQUIRE_SIGNED_RELEASE=false`:

- all four release targets must report `NotSigned`, with no signer or timestamp;
- users must verify SHA-256 checksums and GitHub provenance/SBOM attestations;
- an absent or malformed workflow policy fails the release;
- unsigned mode disables opportunistic signing even if credentials exist;
- re-enabling signing requires a complete publisher/timestamp validation run.

Unsigned distribution does not make the binaries signed by implication; it shifts artifact
authentication to the documented hashes and attestations.

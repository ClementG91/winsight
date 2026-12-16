# Production readiness

**This page is the authoritative statement of what each release is qualified for.** Design notes and
dated records keep the scope they had when they were written. Where they disagree with this page, this
page is current.

## Current status

| Target | Status |
|---|---|
| **Windows 11 x64** | **The published v0.17.1 files passed the full campaign on 2026-12-15**: 32/32 single-VM checks, 7/7 control and 5/5 observer network checks, and 12/12 provenance checks for each run. In-place upgrades passed from published v0.17.0 and v0.16.5. See the [record](validation/2026-12-15-v0.17.1-x64-published-qualification.md). |
| **Arm64 (native)** | **Not fully qualified.** Build, tests, packaging and installer run on a native Arm64 CI runner. The privileged firewall, path-trust, IPC and session behaviour still needs an Arm64 machine. See [ARM64_VALIDATION.md](ARM64_VALIDATION.md). |
| **x64 on Arm64** | **Not qualified.** Application identity under emulation needs Arm64 hardware. |
| **Windows 10** | **Not qualified.** The installer accepts build 19045; that is not a support claim. See the [Windows baseline](INSTALLATION.md#windows-qualification-baseline). |

A result covers the named checks on the named files. It does not qualify other bytes, a later version
or another architecture, and it is not a claim that no defect remains.

## Not proven yet

- Privileged Arm64 operation, and x64 under emulation on Arm64.
- Camera and microphone detection beyond the rows marked as passed in the
  [live matrix](validation/AV_LIVE_MATRIX.md): the VMs have no such device.
- Several users signed in at once, and behaviour across sessions and integrity levels.
- Long runs and sustained load, with measured event loss.
- The refusal of a modified qualification launcher, tried on a disposable VM. Tests cover it; the
  trial has not been run.
- Detection and false-positive rates: no controlled benchmark has been run.
- In-place upgrades to v0.17.1 from versions other than v0.17.0 and v0.16.5.
- An independent human review of the English and Spanish interface. The French flow was reviewed by the
  project owner; all three languages have automated layout and smoke tests.
- The signed Authenticode path (see below).

## Release by release

| Version | x64 result | Detail |
|---|---|---|
| **0.17.1** | **Passed**, published files, 2026-12-15 | 32/32 and the network gate. [Record](validation/2026-12-15-v0.17.1-x64-published-qualification.md) |
| **0.17.0** | **Failed**, published files, 2026-12-13 | 29/32. The MCP cleanup check (05), the upgrade from v0.16.5 (16) and Guardian on a full disk (19) failed; the network gate passed. The cause of the upgrade failure was never identified; it did not recur with v0.17.1. From v0.16.5, upgrade directly to v0.17.1. [Record](validation/2026-12-13-v0.17.0-x64-published-qualification.md) |
| 0.16.5 | Not qualified | The campaign was not run on the published files. Four gates passed on a local build of the same fix, but one of them (19) failed again on v0.17.0. |
| **0.16.4** | **Failed**, published files, 2026-12-11 | 30/32. The dashboard exit left its tracing session running (21) and Guardian on a full disk showed no window (19); the network gate passed. [Record](validation/2026-12-12-v0.16.4-x64-published-qualification.md) |
| 0.16.3 | Tagged, never published | The release stopped at the attestation step. Its contents ship in 0.16.4. |
| **0.16.2** | **Passed**, published files, 2026-12-10 | 32/32 and the network gate. Camera and microphone use on Windows 11 builds 26200 and 26300 is not detected by `av` in this version. [Record](validation/2026-12-11-v0.16.2-x64-published-qualification.md), [earlier CI artifact](validation/2026-12-10-v0.16.2-x64-qualification-80fefce.md) |
| 0.16.1 | Code passed on a local build, 2026-12-07 | All 32 gates and the network gate, over three runs after a harness fix. The published files were not qualified. [Record](validation/2026-12-07-v0.16.1-x64-qualification-006503a.md) |
| 0.16.0 | Not qualified | CI only. |
| 0.15.0 | Not qualified | CI only. It contains the code of candidate `f2d4ef7`, whose CI artifact passed 31/31 and the network gate on 2026-11-14, plus later changes. [Record](validation/2026-11-14-pr167-x64-qualification-f2d4ef7.md) |
| **0.14.2** | **Passed**, published files, 2026-09-28 | 31 gates and the network gate. [Record](validation/2026-09-28-v0.14.2-x64-qualification.md) |
| 0.14.1 | Tagged, never published | Its contents ship in 0.14.2. |
| 0.14.0 | Code exercised on local builds, 2026-09-26 | 32 gates and the network gate. The origin of the test harness was not authenticated before elevation, so this is functional evidence only. [Record](validation/2026-09-26-x64-qualification-fe953fe.md) |
| 0.13.0 and older | **Superseded** | They carry defects fixed in 0.14.0. Their dated records remain in the [index](validation/README.md) as history. |

## How a release is qualified

- The published files are downloaded, and their checksums, build provenance and SBOM attestation are
  verified before anything runs.
- A protected harness, installed from a launcher authenticated before elevation, runs the checks on
  disposable Windows 11 x64 virtual machines. A second machine tests the network boundary.
- A verifier that runs without elevation then checks the origin of the harness, the candidate and the
  evidence.
- A failed gate fails the release. The result is recorded as it is, and the fix goes into a new
  version with its own campaign.

Raw logs stay private, because they can contain machine identifiers and scan findings. The procedure
is in the [VM qualification kit](validation/VM_QUALIFICATION_KIT.md), the records in
[`validation/`](validation/README.md).

## Authenticode policy

SignPath Foundation declined the free application on 2026-07-29 because public adoption signals were
insufficient. Repository policy is therefore deliberately `REQUIRE_SIGNED_RELEASE=false`:

- all four release targets must report `NotSigned`, with no signer or timestamp;
- users must verify SHA-256 checksums and the GitHub provenance and SBOM attestations;
- an absent or malformed workflow policy fails the release;
- unsigned mode disables opportunistic signing even if credentials exist;
- re-enabling signing requires a complete publisher and timestamp validation run.

Unsigned distribution is an accepted, visible limitation: Windows cannot establish a publisher
identity, and authentication rests on the documented hashes and attestations.

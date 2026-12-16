# Validation records

What has been run against a real machine, and what has not. Each record names the **commit**, the
**build** and the **files** it tested, so that a reader can check which binary a result is about. A
record covers only those files. The verdict for each release is in
[`PRODUCTION_READINESS.md`](../PRODUCTION_READINESS.md).

To reproduce a campaign, start with [`VM_QUALIFICATION_KIT.md`](VM_QUALIFICATION_KIT.md). Camera and
microphone detection cannot be proven on a VM without devices: it is checked by hand with
[`AV_LIVE_MATRIX.md`](AV_LIVE_MATRIX.md), where a row not run stays `NOT_RUN`.

## Published releases

| Release | Result | Commit | Build | Record |
|---|---|---|---|---|
| v0.17.1 | **PASS**: 32/32 and the network gate (7/7 control, 5/5 observer); a second 32/32 campaign upgrading from v0.16.5 | `5919211` | release `49571821824` | [2026-12-15](2026-12-15-v0.17.1-x64-published-qualification.md) |
| v0.17.0 | **FAIL**: 29/32, gates 05, 16 and 19; network gate passed | `840b41b` | release `49040521394` | [2026-12-13](2026-12-13-v0.17.0-x64-published-qualification.md) |
| v0.16.4 | **FAIL**: 30/32, gates 19 and 21; network gate passed | `b30dc99` | release `48778146943` | [2026-12-12](2026-12-12-v0.16.4-x64-published-qualification.md) |
| v0.16.2 | **PASS**: 32/32 and the network gate | `a8e6cbc` | release `48458829353` | [2026-12-11](2026-12-11-v0.16.2-x64-published-qualification.md) |
| v0.14.2 | **PASS**: 31 gates and the network gate | `0793f78` | release `36345608152` | [2026-09-28](2026-09-28-v0.14.2-x64-qualification.md) |
| v0.12.0 | **PASS**, downloads only: checksums, attestations, architecture, install, MCP, three-language smoke, uninstall | `b1c46ee` | release `33497585184` | [2026-09-01](2026-09-01-v0.12.0-published-release.md) |

## Candidates and local builds

These results concern code, not the files a user can download.

| Candidate | Result | Record |
|---|---|---|
| v0.16.2 code, CI artifact of `80fefce` | 31/31, then gate 19 after a harness fix | [2026-12-10](2026-12-10-v0.16.2-x64-qualification-80fefce.md) |
| v0.16.1 code, local build of `006503a` | 32 gates over three runs after a harness fix, and the network gate | [2026-12-07](2026-12-07-v0.16.1-x64-qualification-006503a.md) |
| CI artifact of `f2d4ef7`, later part of v0.15.0 | 31/31 and the network gate | [2026-11-14](2026-11-14-pr167-x64-qualification-f2d4ef7.md) |
| v0.14.0 code, local builds of `fe953fe` and `711ded0` | 32 gates and the network gate; origin of the harness not authenticated before elevation | [2026-09-26](2026-09-26-x64-qualification-fe953fe.md) |
| v0.12.0 candidate `dbaded1` | WFP 35/35, trust 13/13, local IPC 7/7, network logon 7/7, observer 3/3 | [2026-09-01](2026-09-01-x64-qualification-dbaded1.md) |
| Dashboard and package `3912d67` | Settings layout, three-language smoke, installer, Windows security posture | [2026-08-25](2026-08-25-ui-windows-posture-3912d67.md) |
| v0.11.6 code, local build of `8486155` | ETW 19/19, WFP 35/35, trust 13/13, local IPC 7/7, network logon 7/7, observer 3/3 | [2026-08-23](2026-08-23-x64-qualification-8486155.md) |
| v0.11.6 CI artifact of `7c9ec93` | Stopped before the candidate ran: no elevated session on the test machine | [2026-08-28](2026-08-28-x64-ci-qualification-7c9ec93.md) |
| `3ad4b92` | Partial x64 campaign, historical | [2026-07-30](2026-07-30-x64-qualification-3ad4b92.md) |
| `f0a3f16`: WFP enforcement, service lifecycle, rollback | 25 checks, 0 failures | [2026-07-23](2026-07-23-wfp-qualification-f0a3f16.md) |
| `f84ac36`: service-path trust, hostile access rights | 11 checks, 0 failures | [2026-07-23](2026-07-23-trust-boundary-f84ac36.md) |
| `c9177cd`: multi-user IPC boundary | 7 checks, 0 failures | [2026-07-23](2026-07-23-ipc-boundary-c9177cd.md) |

[`2026-07-23-firewall-enforcement-x64.md`](2026-07-23-firewall-enforcement-x64.md) is **invalid** and
kept on purpose: its script could accept a mixed filter state, skip a failed probe and observe a
service bound to another binary. It records what that script printed. It is not evidence.

## Not run

| Gate | Why |
|---|---|
| Native Arm64 privileged runtime | CI covers build, packaging and installer. The firewall, trust, IPC and session gates need an isolated Arm64 machine. See [`ARM64_VALIDATION.md`](../ARM64_VALIDATION.md). |
| x64 emulated on Arm64 | Application identity under emulation has no x64 equivalent and needs Arm64 hardware. |
| Signed Authenticode path | Releases are unsigned by policy; no certificate is configured. |
| Most live camera and microphone rows | They need real devices. See [`AV_LIVE_MATRIX.md`](AV_LIVE_MATRIX.md). |
| Several signed-in users, endurance and sustained load | No campaign has been run. |

## Reading a failure

A red gate is investigated before it is blamed on the product or on the test harness, and both have
happened. The three July gates first failed because of defects in their own scripts; gates 19 and 21
later exposed defects in published releases. A record keeps its failed attempts instead of
replacing them with the final green run.

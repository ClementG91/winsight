# Roadmap

What WinSight is for, what it deliberately does not do, and what is planned. What a release contains
is in the [CHANGELOG](../CHANGELOG.md), and what has been qualified is in
[PRODUCTION_READINESS.md](PRODUCTION_READINESS.md).

## Why this exists

Windows has no equivalent of Objective-See: a coherent family of free, open-source, transparent
security tools aimed at a normal user rather than an enterprise SOC. What exists is either an
enterprise EDR (expensive, opaque, agent-heavy), a single-purpose utility with no common language for
its findings, or freeware with an unclear business model.

WinSight's bet is that the valuable part is not any one detection - most are documented Windows
mechanisms - but **one auditable roof** over them, with a shared report shape, a shared signature
verifier, and an explicit refusal to phone home.

## Scope decisions

- **User-mode first, no kernel driver.** A production minifilter needs a signed certificate and a
  separate safety programme. Detecting and alerting without a driver is useful; a half-built driver is
  a liability on someone's boot path.
- **No automatic remediation; operator-confirmed, reversible response.** Scanners report and never act
  on their own. Every action is started by the user, checked again against the live target, recorded in
  an append-only journal, and reversible where the platform allows (quarantine and restore rather than
  delete). The firewall blocks only what the user chose, or
  every application without a rule if an administrator turned asking on. Ransomware protection plants visible decoys
  and never modifies an existing file.
- **One report shape.** Every scanner emits the same `ToolReport`, so the CLI, dashboard and MCP server
  show the same meaning without duplicating detection logic.
- **No account, no telemetry, no paywall.** Non-negotiable.
- **Small tools, one roof.** Each scanner stands alone and is testable alone.

## Available today

- Read-only scanners, shared by the dashboard, the CLI and the MCP server: see
  [DETECTIONS.md](DETECTIONS.md).
- A per-application outbound firewall on the Windows Filtering Platform, off until an administrator
  arms it, with an option to block applications without a rule and ask: see [WFP_DESIGN.md](WFP_DESIGN.md).
- Guardian, which watches startup items live and asks for a decision: see
  [GUARDIAN_DESIGN.md](GUARDIAN_DESIGN.md).
- Optional ransomware protection with decoys and burst detection, and a decision from its alert: see
  [RANSOMWARE_DESIGN.md](RANSOMWARE_DESIGN.md).
- Camera and microphone alerts that name the process and can silence or close the application.
- Starting with Windows, as a setting that is off by default.

## Planned

In no promised order and without dates:

- blocking machine-wide startup items from Guardian, which today blocks only per-user ones;
- naming the process behind more detections without elevation, where Windows allows it: see
  [ATTRIBUTION_DESIGN.md](ATTRIBUTION_DESIGN.md).

## Waiting on something else

- **Privileged Arm64 qualification** needs a Windows on Arm machine, which the project does not have.
  The protocol and scripts exist and ship in the Arm64 package: see
  [ARM64_VALIDATION.md](ARM64_VALIDATION.md). Until it is run it stays `NOT_RUN`.
- **Authenticode signing** needs a certificate. The fail-closed signing path exists, SignPath
  Foundation declined the free application on 2026-07-29 for lack of public adoption signals, and the
  project has decided not to buy a commercial certificate for now. See [RELEASE.md](RELEASE.md).

## Deliberately not planned

| Not building | Why |
|---|---|
| Kernel minifilter for blocking | Needs a signed driver and a safety programme; deferred, not abandoned |
| Cloud console or fleet management | Would require telemetry |
| Signature-based malware detection | That is antivirus; WinSight is triage and visibility |
| Silent automatic remediation | A tool that deletes things on its own cannot be trusted |
| In-process Explorer extension | A crash surface in every file window; the signature check runs out of process |

The technical layering and locked decisions are in [ARCHITECTURE.md](ARCHITECTURE.md).

# Camera and microphone: live detection matrix

The Hyper-V campaign runs on VMs with no camera and no microphone. It proves that `av`, `av --watch`
and the dashboard alert start, read and stop correctly; it proves nothing about detection. Detection is
checked by hand, on a real Windows 11 machine, with this matrix. Each row records the build, the
device, the command, the result and the date. A row not run stays `NOT_RUN`; it is never inferred from
another.

Run every command from an ordinary (not elevated) console unless the row says otherwise, and check it
with `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')`.

| # | Scenario | Command | Expected | Status |
|---|---|---|---|---|
| 1 | Camera already streaming before `av` starts (26300) | `winsight av --json` | active, live camera source, the capturing app's `pid` | Pass on v0.16.3 code, 2026-12-11 (Phone Link virtual camera, Windows Camera, unelevated and elevated) |
| 2 | Same on build 26200 | as 1 | as 1 | NOT_RUN |
| 3 | Camera start and stop while watching | `winsight av --watch` | one `[ON]` then one `[OFF]`, with the `pid` | Pass on v0.16.3 code, 2026-12-11 (26300, virtual camera) |
| 4 | Physical USB camera | as 1 and 3 | as 1 and 3 | NOT_RUN (no physical camera on the test machine) |
| 5 | Two apps on one camera, then one closes | `av --watch` | both seen; the one still capturing stays `[ON]` | NOT_RUN |
| 6 | Camera unplugged while streaming | `av --watch` | `[OFF]`, no error, no stale use | NOT_RUN |
| 7 | App killed while streaming (no stop report) | `av --watch`, then `av` | the use ends; it is never named after another process that reuses the pid | NOT_RUN |
| 8 | Microphone, shared mode (any recorder) | `av --watch` | `[ON]`/`[OFF]` with the `pid` | NOT_RUN on 0.16.4 |
| 9 | Microphone, exclusive mode | `av --watch` | not seen live (documented limit); consent store only, where Windows writes it | NOT_RUN |
| 10 | Two users signed in (fast user switching) | `av` in each session | each session sees its own captures | NOT_RUN |
| 11 | Media Foundation absent (Windows N without the Media Feature Pack) | `av` | a gap for the camera source, never "nothing in use" | NOT_RUN |
| 12 | Camera report later than 1.5 s | `av` right after starting the camera | may miss it (documented heuristic); `av --watch` sees it | NOT_RUN |
| 13 | The camera monitor starts, and stops from another thread | `CameraSensorActivitySourceApartmentTests` with `WINSIGHT_REQUIRE_CAMERA_MONITOR=1` | started in all four thread pairs, no error on stop | Pass on the code after v0.16.5, 2026-12-12 (26300, no camera in use): stopped in 0 to 4 ms |
| 14 | Same while a camera is streaming, and a stop slower than one second | as 13, during row 1 | the dashboard still exits, its ETW session closed | NOT_RUN |

Rows 13 and 14 say whether the monitor really ran. Without that variable the same tests also pass where it
never started, which is what they are for on a machine without Media Foundation, and no evidence here.

Limits stated in the product documentation ([DETECTIONS.md](../DETECTIONS.md)): the 1.5 s wait of a
one-shot `av` is a measured heuristic; exclusive-mode microphone capture has no shared-mode session;
capture that bypasses the audio engine or the camera frame server is not seen.

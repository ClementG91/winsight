# Phase 4, RansomWhere-class ransomware behavior detection

Status: **increments 1–4 implemented and validated end-to-end on a real machine.** The pure
heuristics core (Shannon-entropy scoring + bounded windowed burst detector), canary/decoy planting,
the file-system watcher, entropy-on-write sampling, and the opt-in dashboard toggle with a loud tray
alert. The watcher is user-mode (it watches the user's own directories, no elevation) and its runtime
is covered by real-`FileSystemWatcher` functional tests plus a live end-to-end test on the installed
build. What remains is elevation-gated: naming the *process* responsible, and *stopping* the write.

**Protection is opt-in, deliberately.** This is the only WinSight feature that plants persistent
files in the operator's personal folders, so nothing is planted until they tick "Ransomware
protection". Decoys are visible, swept on start if an earlier
run died without cleaning up, and removed when the toggle is cleared or WinSight closes.

## Goal

Objective-See's RansomWhere? watches for the *behavior* of ransomware rather than a
signature: a process rapidly encrypting, renaming, or deleting many files. WinSight's Phase 4
does the same, user-mode, reusing the exact discipline that made the firewall and Guardian
solid - **all the decisions live in a pure, unit-tested core; the OS-facing watcher is a thin,
separately-validated shell.**

## The two signals

1. **Canary / decoy files.** Plant visible, machine-varied decoy files in the directories ransomware sweeps
   (Documents, Desktop, Pictures, …). A decoy has *no legitimate reason to change*, so a single
   touch is a high-confidence signal that fires immediately.
2. **Behavioral burst.** Ransomware's tell is volume and speed. Count recent suspicious file
   events - a freshly written plain file with high Shannon entropy, a supported container whose
   expected signature disappeared **and** whose content has high entropy, a rename, or a delete -
   in a short sliding window, and fire once when they cross a threshold.

Neither is a verdict on its own; together, and tuned conservatively, they catch the behavior
while a security tool that cries wolf on ordinary activity would be worse than nothing.

## The pure core

- **`ShannonEntropy`** - entropy of a byte buffer in bits/byte (0..8). Encrypted/compressed data
  sits near 8; text and structured formats well below. `LooksEncrypted` requires both a minimum
  sample size (so a tiny high-entropy fragment cannot trigger) and a conservative threshold.
- **`RansomwareBurstDetector`** - a bounded, clock-injected sliding-window counter. `Observe`
  returns true **exactly once per burst** (or immediately on a touched canary), so the caller
  alerts once, not once per file. It is bounded (it stops accumulating once fired, until `Reset`)
  and pure (the caller supplies each event's timestamp), so it is fully unit-tested.

### Firing once per burst means someone must re-arm it

The detector deliberately latches: once fired it ignores further signals until `Reset()`. That is
what turns one encryption wave into one alert instead of one alert per file - but it also means the
**owner of the detector is responsible for re-arming it**, and forgetting to is not a small bug.

`RansomwareMonitor` therefore calls `Detector.Reset()` immediately after forwarding each `Detected`
event. Without it, the first alert of a session was the *only* alert that session: a second wave, or
one the operator missed while away from the machine, produced nothing. A security tool whose silence
stops meaning "nothing is happening" is worse than one that never alerted, because the operator
trusts the silence. This was a real defect, found by live testing rather than by review, and is now
pinned by `Monitor_ReArmsAfterAnAlert_SoASecondWaveStillFires`.

## Increments

1. **Heuristics core.** ✅ Done. `ShannonEntropy` and `RansomwareBurstDetector`, described above -
   pure, clock-injected, fully unit-tested, no I/O.
2. **Canary manager + file watcher.** ✅ Done. `CanaryManager` plants visible decoys in the
   protected directories and answers `IsCanary`; `RansomwareSignalClassifier` (pure) maps a change to
   a signal; `RansomwareFileWatcher` runs a `FileSystemWatcher` over the dirs, classifies each change,
   and feeds the burst detector; `RansomwareMonitor` wires them and cleans up verified decoys on dispose. A
   touched canary fires immediately; a suspicious-content/rename/delete burst fires once. User-mode,
   real-machine validated by functional tests. Content inspection runs on the dedicated drain thread,
   never in the filesystem callback.
3. **Entropy sampling on write.** ✅ Done. `RansomwareEntropySampler` reads a bounded 4 KB prefix
   (sharing flags that never fight the writer; any I/O trouble yields false, never an exception) and
   scores it with `ShannonEntropy`. Plain formats still require a minimum sample and a conservative
   threshold. Common compressed/container formats add an independent integrity gate: a healthy ZIP,
   image, media container, PDF, PE, MSI, VHDX, WebAssembly or OneNote signature returns immediately;
   only a missing expected signature **plus** high entropy counts. Password-protected Office OOXML is
   accepted in both its normal ZIP and legitimate encrypted OLE Compound File envelope. Formats that
   have no reliable leading signature remain excluded rather than guessed. Ransomware's own extensions
   (.locked, .encrypted, …) are still scored, and in-place encryption that destroys the original
   container header is now covered without treating an ordinary Office/photo/archive save as suspicious.
4. **Dashboard alert.** ✅ Done. An opt-in "Ransomware protection" toggle in the dashboard starts and
   stops the monitor (planting runs off the UI thread; clearing the toggle cleans up verified decoys).
   `RansomwarePresenter` maps a detection to a localization key and a detail line that shows only the
   file NAME - never the directory tree, so an alert cannot leak a folder layout into a screenshot.
   A touched canary is presented as critical, a burst as a warning, on the proven `ShowBalloonTip`
   path, localized en/fr/es.

### Container-integrity limits and hot-path cost

The integrity gate is a bounded heuristic, not a container parser. It cannot distinguish ransomware
that deliberately preserves a valid header while encrypting only later ranges, and it deliberately
does not infer damage for formats without a stable prefix (for example Brotli, generic `.bak` files,
and ISO images whose descriptor is beyond the 4 KB sample). Canary, rename/delete burst and process
attribution signals remain independent coverage for those cases. A mislabeled high-entropy file can
also look like a destroyed container, but it still needs twelve distinct suspicious paths in the
three-second burst window; one damaged or partially written file does not alert by itself.

The permanent Release probe at
`tests/validation/WinSight.RansomwareHotPathProbe` measures both the pure decision and the complete
open/read/classify path. On the 2026-09-20 development machine, the pure healthy-OOXML fast path was
186 ns/op with 0 B/op, destroyed high-entropy OOXML was 5.1 µs/op with 0 B/op, and the warm cached
file path was 89–95 µs/op with 336 B/op. These are observations, not cross-machine budgets. The
sampler uses a 4 KB stack buffer; the previous per-event 4 KB managed allocation is gone.

## Cleanup ownership and upgrades

Cleanup checks the creation-time file identity and the original document bytes on the same open
Windows handle, with concurrent writes and deletion excluded, then requests deletion on that
handle. A pathname or a matching filename alone never authorizes deletion. Modified documents,
replacement files (even with identical content), final symlinks and unverifiable identities are
preserved. Version 2 manifests retain file identities for crash recovery. Legacy path-only
manifests cannot prove ownership: their files are preserved and may require manual cleanup after
an upgrade. An unreadable, malformed or oversized manifest authorizes no deletion.

The sharing and deletion behavior follows the Windows contracts for
[CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew) and
[SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle).

Manifest records are kept for every directory, not only the directories of the current session:
a session that manages fewer folders (for example when Downloads is unavailable) leaves the other
records untouched, and deletion still requires the expected decoy path for the caller's directories.

The watcher evaluates changes and notifies on a dedicated thread. Each subscriber is contained: a
failing handler is counted (`NotificationFailures`), other handlers still receive the alert, the
burst detector is re-armed, and processing continues; an unexpected evaluation failure is counted as
a processing fault. Both make coverage incomplete (partial in the protection badge). The decoy seed is
created atomically on first use so every component derives the same decoy names.

Manifest updates (plant, session cleanup, orphan sweep) are serialized across threads and processes
by a named mutex, each merges with the records on disk, and the file is replaced atomically (temp
file, flush, move). A session holds a named mutex for as long as it runs and stamps its records with
that session id; an orphan sweep leaves the decoys of a live session alone, and a session that never
planted does not touch the manifest. Before this, the launch sweep racing restored protection could
erase the new session's records (stranding its decoys after a crash) or delete its live decoys, and
disposing an unstarted monitor deleted the manifest outright.

A preserved file keeps its decoy name, so a later session cannot plant a decoy there. The protection
badge therefore counts a directory as armed only when its watch is live **and** its full decoy set was
planted by the current session and is still present (a decoy deleted or renamed later no longer counts). A folder whose decoy names are all occupied is reported as failed
coverage (or partial, when other folders are armed); the preserved files are never deleted to make
room. The operator can move or remove those files manually to restore decoy coverage.

## What this cannot do (stated on purpose)

- **It detects and alerts; it does not stop the encryption by itself.** A window lists the programs that may
  be responsible, and you can suspend, resume or end one. Nothing happens without a click, files already
  changed stay changed, and the program may not be found. WinSight does not block file I/O. **Windows provides a separate prevention feature** - Microsoft Defender's Controlled Folder Access
  refuses untrusted writes to protected folders at the kernel - so rather than half-build a competing
  driver, WinSight reports its *configured and observed operational posture*. The `integrity` scan
  reads Defender WMI unelevated and only reports Protecting when CFA is Enabled and Defender reports
  `AMRunningMode=Normal`, antivirus enabled and real-time protection enabled. Disabled, audit and
  disk-modification-only modes are notable; a machine whose antivirus is a non-Microsoft product
  reports `AMRunningMode=Not running` and is reported as **Defender not running**, notable, rather
  than as an unreadable posture; missing/malformed provider evidence is explicitly
  unavailable and notable. This reports posture, not a guarantee of a particular blocked write.
  WinSight reads and reports; it never toggles Controlled Folder Access itself.
  See `ControlledFolderAccessReader`/`ControlledFolderAccessTriage`.
- **Process attribution is limited without elevation.** A `FileSystemWatcher` reports *what*
  changed, not *which process* changed it; attributing the burst to a PID needs an ETW file
  provider or the minifilter, both elevated. The canary and burst signals fire on the behavior
  regardless; naming the culprit is a later, elevated bonus.
- **It is bounded and conservative.** Thresholds are tuned so ordinary bulk operations (a backup,
  an archive extract) do not trip it lightly. The detector latches on firing so one wave is one
  alert rather than one per file, and `RansomwareMonitor` re-arms it immediately afterwards so the
  next wave still alerts - bounded state, but never a permanently silent detector.
- **Alerts are subject to the OS, not just to us.** Windows suppresses tray balloons under Focus
  Assist (including its automatic full-screen rule), and throttles an app that
  posts many toasts in quick succession. Both are Windows behaviours WinSight cannot override, and
  both look exactly like "the alert is broken" when testing by hand - check the notification centre
  and the Focus Assist state before concluding a detection failed. Because of this, every detection
  is also written to a local **alert journal** (`%LocalAppData%\WinSight\alerts.log`, see
  `AlertJournal`) *before* the balloon is raised, so a suppressed or missed alert still leaves a
  record. Fields, entries and file size are bounded; malformed/unreadable input is reported, and an
  oversized journal is preserved aside before a fresh one is created. A detection that leaves no
  trace is indistinguishable from no detection at all.

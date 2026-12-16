using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using WinSight.Application;
using WinSight.Attribution;
using WinSight.AvMonitor;
using WinSight.Persistence;
using WinSight.Ransomware;
using WinSight.Reporting;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace WinSight.Dashboard;

public partial class MainWindow
{
    /// <summary>
    /// Begins real-time persistence monitoring (Guardian) for as long as the dashboard runs. Seeding
    /// the baseline is a full persistence scan, so it runs off the UI thread to keep startup snappy;
    /// a genuinely new startup item then raises a tray balloon.
    /// </summary>
    private void StartGuardian()
    {
        StartCameraMicWatch();
        RestoreNetworkAppAlerts();
        StartAttribution();
        SweepOrphanedDecoys();
        _guardian.Detected += OnGuardianDetected;
        _guardian.CoverageGained += OnGuardianCoverageGained;
        Task.Run(() =>
        {
            try
            {
                _guardian.Start();
                _guardianStarted = true;
            }
            catch (OperationCanceledException) when (_disposed)
            {
                // Closing the dashboard cancels the initial scan.
            }
            catch (Exception ex) when (!WinSight.NetMonitor.EtwFailure.IsCatastrophic(ex))
            {
                // Monitoring is best-effort: if the initial scan or watcher arming fails, the
                // dashboard still works and the on-demand persistence scan is unaffected. It is no
                // longer silent, though: the protection badge reports the monitor as failed. The
                // filter is broad because a narrow one let other failures skip the restore below.
                _guardianStartFailed = true;
            }
            finally
            {
                Dispatcher.BeginInvoke(RestoreRansomwareProtection);
            }
        });
    }

    /// <summary>
    /// Removes decoys a previous run left behind, before anything else touches them.
    /// </summary>
    /// <remarks>
    /// This used to run only from <c>RansomwareMonitor.Start</c>, i.e. only when protection was
    /// switched on. Since the switch was never remembered either, rebooting Windows with protection
    /// on left hidden decoys in the operator's folders that nothing would ever clean up: the next
    /// launch came back off, so the sweep never ran. Doing it at application start closes that,
    /// whatever the operator chooses next.
    /// </remarks>
    private void SweepOrphanedDecoys() => Task.Run(() =>
    {
        try
        {
            CanaryManager.RemoveOrphans(CanaryManager.DefaultDirectories());
        }
        catch (Exception ex) when (ex is IOException
                                     or UnauthorizedAccessException
                                     or System.Security.SecurityException)
        {
            // A decoy that cannot be deleted is retried on the next launch.
        }
    });

    /// <summary>
    /// Puts the toggle back where the operator left it, and turns protection back on if it was on.
    /// </summary>
    /// <remarks>
    /// Setting IsChecked raises Checked, which is what actually restarts protection; the guard on
    /// _ransomware keeps that idempotent. Restoring silently would be wrong for the one feature that
    /// writes to the operator's folders, so the protection badge reflects the result either way.
    /// </remarks>
    private void RestoreRansomwareProtection()
    {
        if (_disposed)
        {
            return;
        }
        if (_protectionSettings.RansomwareProtectionEnabled)
        {
            RansomwareProtection.IsChecked = true;
        }
        RefreshProtectionHealth();
        _protectionHealthTimer.Start();
    }

    private void RefreshProtectionHealthOnTick(object? sender, EventArgs e) => RefreshProtectionHealth();

    /// <summary>
    /// Begins watching registry writes so a persistence alert can name the program that installed
    /// the entry, when the dashboard is elevated enough to open a kernel trace session.
    /// </summary>
    /// <remarks>
    /// Started only when elevated, deliberately. Starting it regardless would open a privileged
    /// session on every launch just to have it refused, and the refusal would be indistinguishable
    /// from a quiet machine. Unelevated, the alert simply carries no author — which is the honest
    /// answer, and never blocks the detection itself.
    /// </remarks>
    private void StartAttribution()
    {
        if (!AttributionHost.IsElevated())
        {
            return;
        }
        // The watcher records every registry write, but files only where it is told to look: a busy
        // machine writes thousands of files a second and the correlation index is small on purpose.
        // The scope names the two sets a detection can actually ask about — the startup folders and,
        // once protection plants them, the ransomware decoys.
        _attribution = new AttributionHost(new WriteAttributionWatcher(_attributionScope.ShouldRecord));
        _attribution.Start();
    }

    /// <summary>
    /// Begins real-time camera/microphone watching for as long as the dashboard runs.
    /// </summary>
    /// <remarks>
    /// The detector existed but nothing hosted it, so "your webcam just turned on" — the signal an
    /// OverSight-class monitor exists to give — never reached anyone using the app. Only activations
    /// raise a balloon; a device being released is not a security event, though both are journalled
    /// so the record shows how long something was watching or listening.
    /// </remarks>
    private void StartCameraMicWatch()
    {
        _avWatch.Detected += OnCameraMicDetected;
        _avWatch.Start();
        _cameraMicStarted = true;
    }

    private void OnCameraMicDetected(object? sender, DeviceEvent e)
    {
        var usage = e.Usage;
        // On this detection thread, not the UI thread: naming the process enumerates them all. The
        // composer never throws for a failed lookup, so the alert below always goes out.
        var allowedBy = e.Kind == AvEventKind.Activated ? _captureDecision.SuppressingRule(usage) : null;
        var composed = _avAlerts.Compose(e, DateTimeOffset.Now, allowedBy);
        // Journal before the balloon, for the same reason as every other detection: Windows may drop
        // the balloon and a detection that leaves no trace is indistinguishable from no detection.
        var alert = composed.Journal;
        _ = AlertJournal.TryAppend(alert); // a failed write is counted and shown in protection health

        // An allowed application stays in the journal, which names the rule that kept it off the screen.
        if (e.Kind != AvEventKind.Activated || allowedBy is not null)
        {
            return;
        }

        var message = (usage.Kind, e.AlreadyInUse) switch
        {
            (DeviceKind.Webcam, true) => Text["AvWebcamInUse"],
            (DeviceKind.Webcam, false) => Text["AvWebcamActivated"],
            (_, true) => Text["AvMicrophoneInUse"],
            (_, false) => Text["AvMicrophoneActivated"],
        };
        // Asynchronous: the detection thread must not wait for the UI thread, which during shutdown
        // is itself waiting for that detection thread to stop.
        Dispatcher.BeginInvoke(() =>
        {
            if (_disposed)
            {
                return;
            }
            _balloonAlert = alert;
            var process = composed.ProcessLabel is { } label
                ? Text.Format("AlertProcess", label)
                : Text["AlertNoProcess"];
            _trayIcon.ShowBalloonTip(
                5000,
                Text["AvBalloonTitle"],
                $"{UntrustedDisplayText.Neutralize(composed.AppLabel)} — {message}"
                    + $"{Environment.NewLine}{UntrustedDisplayText.Neutralize(process)}",
                Forms.ToolTipIcon.Warning);
            OfferCaptureDecision(usage, composed);
        });
    }

    /// <summary>
    /// Turns on ransomware protection. This is opt-in because it is the only WinSight feature that
    /// writes into the operator's own folders: it sweeps decoys orphaned by an earlier crash, plants
    /// fresh hidden ones, and watches them. Planting is file I/O, so it runs off the UI thread.
    /// </summary>
    private void RansomwareProtection_Checked(object sender, RoutedEventArgs e)
    {
        if (_initializing || _disposed || _ransomware is not null)
        {
            return;
        }

        var monitor = RansomwareHost.CreateDefault();
        monitor.Detected += OnRansomwareDetected;
        _ransomware = monitor;
        _protectionSettings.SetRansomwareProtectionEnabled(true);
        Task.Run(() =>
        {
            try
            {
                monitor.Start();
                // Only now do the decoy paths exist, so only now can attribution be told to watch
                // them. Without this the alert names what was touched and never who touched it,
                // which is the difference between "something is wrong" and "kill this process".
                _attributionScope.WatchCanaries(monitor.Canaries);
            }
            catch (Exception ex) when (ex is IOException
                                         or UnauthorizedAccessException
                                         or System.Security.SecurityException)
            {
                // Best-effort: a folder we cannot write leaves protection partial, not broken - and
                // "partial" is now something the operator can see rather than a green tick.
            }
            Dispatcher.BeginInvoke(RefreshProtectionHealth);
        });
    }

    /// <remarks>
    /// The choice is persisted here and not in <see cref="StopRansomwareProtection"/>, which
    /// <see cref="Dispose"/> also calls: closing the dashboard removes the decoys but must not be
    /// read as the operator turning protection off.
    /// </remarks>
    private void RansomwareProtection_Unchecked(object sender, RoutedEventArgs e)
    {
        if (!_initializing)
        {
            _protectionSettings.SetRansomwareProtectionEnabled(false);
        }
        StopRansomwareProtection();
        RefreshProtectionHealth();
    }

    /// <summary>
    /// Recomputes what the real-time protections are actually doing and renders it.
    /// </summary>
    /// <remarks>
    /// Guardian's armed-location count, the ransomware watcher's directory count and its dropped-event
    /// counters all existed before this and were read nowhere, so a monitor that started and saw
    /// nothing rendered exactly like one that was working. This is the one place that difference
    /// becomes visible.
    /// </remarks>
    private void RefreshProtectionHealth()
    {
        if (_disposed)
        {
            return;
        }

        // Retry transient presentation failures even after the journal recovered.
        DrainGuardianDecisions();
        var guardianCoverage = _guardian.WatchCoverage;
        var guardianDiagnostics = _guardian.Diagnostics;
        // A journal that cannot be written leaves the fault for the next refresh; the tooltip below
        // still shows Guardian as partial meanwhile. Nothing here may throw into the refresh timer.
        try
        {
            _guardianFaultJournal.Record(guardianDiagnostics.LastFault);
        }
        catch (Exception ex) when (!WinSight.NetMonitor.EtwFailure.IsCatastrophic(ex))
        {
            // Retried on the next refresh, as a refused write is.
        }
        var ransomware = _ransomware;
        var monitors = new List<MonitorHealth>
        {
            GuardianHost.Health(_guardianStarted, _guardianStartFailed, guardianCoverage, guardianDiagnostics),
            _avWatch.Health(enabled: _cameraMicStarted),
            RansomwareHost.Health(ransomware, requestedWhenOff: 0),
            NetworkAppWatch.Health(_networkApps),
        };
        var attributionHealth = _attribution?.Health;
        if (attributionHealth is not null)
        {
            monitors.Add(AttributionNote.Monitor(attributionHealth));
        }

        var health = new RealTimeProtectionHealth(monitors);
        ProtectionHealthDot.Fill = new System.Windows.Media.SolidColorBrush(
            health.Overall switch
            {
                ProtectionState.Active => System.Windows.Media.Color.FromRgb(0x4A, 0xDE, 0x80),
                ProtectionState.Partial => System.Windows.Media.Color.FromRgb(0xFB, 0xBF, 0x24),
                ProtectionState.Failed => System.Windows.Media.Color.FromRgb(0xF8, 0x71, 0x71),
                _ => System.Windows.Media.Color.FromRgb(0x94, 0xA3, 0xB8),
            });
        ProtectionHealthText.Text = string.Format(
            System.Globalization.CultureInfo.CurrentCulture,
            Text["ProtectionHealthSummary"],
            health.HealthyCount,
            health.RunningCount);
        var tooltip = health.Lines().ToList();
        if (GuardianHost.DiagnosticsLine(guardianDiagnostics) is { } guardianLine)
        {
            tooltip.Add(guardianLine);
        }
        if (attributionHealth is not null)
        {
            tooltip.Add(AttributionNote.DiagnosticsLine(attributionHealth));
        }
        if (AlertJournal.WriteFailures > 0)
        {
            tooltip.Add($"Alert journal: {AlertJournal.WriteFailures} write failure(s); last: "
                + (AlertJournal.LastWriteFailure?.GetType().Name ?? "unknown"));
        }
        if (_guardianDecisions.Count > 0 || _guardianWindowFailures > 0 || _guardianDecisions.OverflowCount > 0
            || AlertJournal.WriteFailures > 0)
        {
            tooltip.Add($"Guardian: callbacks={Interlocked.Read(ref _guardianCallbacks)}, UI={_guardianUiCallbacks}, "
                + $"batched={_pendingDetections.Count}, waiting={_guardianDecisions.Count}, "
                + $"shown={_guardianWindowsShown}, window failures={_guardianWindowFailures}, "
                + $"queue overflow={_guardianDecisions.OverflowCount}");
        }
        var details = string.Join(Environment.NewLine, tooltip);
        ProtectionHealthBadge.ToolTip = details;
        // The dot's colour and the tooltip were the only places the state showed, and neither reaches
        // a screen reader or UI Automation: the badge's accessible name is a fixed label. The state
        // and its details travel with the text element too.
        System.Windows.Automation.AutomationProperties.SetItemStatus(ProtectionHealthText, health.Overall.ToString());
        System.Windows.Automation.AutomationProperties.SetHelpText(ProtectionHealthText, details);
        _retryGuardianTrayItem.Visible = GuardianHost.CanRetry(guardianDiagnostics);
    }

    private readonly GuardianFaultJournal _guardianFaultJournal = new();

    private void RetryGuardian()
    {
        if (_disposed)
        {
            return;
        }
        _guardian.RetryNow();
        RefreshProtectionHealth();
    }

    /// <summary>Stops protection and removes every planted decoy. Safe to call when already off.</summary>
    private void StopRansomwareProtection()
    {
        var monitor = _ransomware;
        _ransomware = null;
        if (monitor is null)
        {
            return;
        }
        monitor.Detected -= OnRansomwareDetected;
        // Stop recording writes to decoys that are about to stop existing, so the correlation index
        // is not held open on paths nothing will ever ask about again.
        _attributionScope.ForgetCanaries();
        try { monitor.Dispose(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // The watcher has stopped and owner release is independent. Retained files/metadata
            // are recovery evidence; a refusal must not crash the UI or imply complete cleanup.
            _ = AlertJournal.TryAppend(new SecurityAlert(DateTimeOffset.Now, "Ransomware", "CleanupIncomplete",
                "Canary cleanup was incomplete; preserved files and accounting require recovery review."));
        }
    }

    private void OnRansomwareDetected(object? sender, RansomwareDetectedEventArgs e)
    {
        // Journal FIRST, balloon second. Windows may suppress the balloon entirely (Focus Assist, or
        // its throttling of an app posting several toasts quickly), and a detection that leaves no
        // trace is indistinguishable from no detection at all.
        var alert = new SecurityAlert(
            DateTimeOffset.Now,
            "Ransomware",
            e.Kind.ToString(),
            RansomwarePresenter.AlertDetail(
                e.Kind,
                e.Path,
                _attribution is { } attribution ? attribution.Attribute : null,
                detectedAtUtc: null,
                // Carried so a nameless alert says why it is nameless. "Not elevated" and "watching
                // and saw nothing" call for different responses, and a silent absence reads as the
                // second when it is usually the first.
                health: _attribution?.Health));
        _ = AlertJournal.TryAppend(alert); // a failed write is counted and shown in protection health

        Dispatcher.BeginInvoke(() =>
        {
            if (_disposed)
            {
                return;
            }
            _balloonAlert = alert;
            // Louder and longer than a persistence alert: this is the one event where minutes matter.
            _trayIcon.ShowBalloonTip(
                10000,
                Text["RansomwareBalloonTitle"],
                $"{Text[RansomwarePresenter.AlertMessageKey(e.Kind)]}\n"
                + UntrustedDisplayText.Neutralize(RansomwarePresenter.Detail(e.Kind, e.Path)),
                RansomwarePresenter.IsCritical(e.Kind) ? Forms.ToolTipIcon.Error : Forms.ToolTipIcon.Warning);
            OfferRansomwareDecision(e, alert.TimeUtc);
        });
    }

    private void DrainGuardianDecisions()
    {
        if (_disposed || _drainingGuardianDecisions || _guardianDecisions.Count == 0)
        {
            return;
        }

        // Showing a WPF window can dispatch nested callbacks.
        _drainingGuardianDecisions = true;
        try
        {
            _guardianDecisions.Drain(MaxOpenAlertWindows - _openAlertWindows.Count, TryShowAlertWindow);
            // Report the remaining backlog after successful presentations, not the item just shown.
            foreach (var window in _openAlertWindows.Values)
            {
                window.SetPendingDecisions(_guardianDecisions.Count);
            }
        }
        finally
        {
            _drainingGuardianDecisions = false;
        }
    }

    private void OnGuardianDetected(object? sender, PersistenceDetectedEventArgs e)
    {
        Interlocked.Increment(ref _guardianCallbacks);
        var detection = e.Detected;
        var detail = PersistenceMonitorPresenter.AlertDetail(
            detection,
            _attribution is { } attribution ? attribution.Attribute : null,
            _attribution?.Health);
        // An Allow rule silences the interruption, never the record: the arrival is journalled either
        // way, naming the rule, so a rule planted by software running as this user cannot make a
        // persistence item vanish. The rule store fails open, so an unreadable store announces.
        var allowedBy = _alertPresenter.SuppressingRule(detection.Entry);
        var ownEntry = _signInStartup?.IsOwnEntry(detection.Entry) == true;
        var alert = new SecurityAlert(
            DateTimeOffset.Now,
            "Guardian",
            detection.Entry.Vector.ToString(),
            ownEntry ? PersistenceMonitorPresenter.OwnEntryDetail(detail)
                : allowedBy is null ? detail
                : PersistenceMonitorPresenter.SuppressedDetail(detail, allowedBy.Id));
        var journaled = AlertJournal.TryAppend(alert);

        // The operator already decided on an allowed item, and on WinSight's own start at sign-in: they
        // are recorded above and not announced.
        if (allowedBy is null && !ownEntry)
        {
            Dispatcher.BeginInvoke(() =>
            {
                if (_disposed)
                {
                    return;
                }
                _guardianUiCallbacks++;
                // A count in a balloon cannot lead to a journal entry that was never written.
                // Present this arrival independently of the debounce timer, even during a burst.
                if (_guardianDecisions.Route(detection, journaled))
                {
                    _pendingDetections.RemoveAll(pending => pending.Identity == detection.Identity);
                    DrainGuardianDecisions();
                    return;
                }
                // A retried arrival must not appear twice in one balloon batch.
                _pendingDetections.RemoveAll(pending => pending.Identity == detection.Identity);
                _pendingDetections.Add(detection);
                _pendingAlert = alert;
                // Restarting the timer coalesces a burst: the balloon is raised once arrivals stop.
                _guardianBalloonTimer.Stop();
                _guardianBalloonTimer.Start();
            });
        }

        if (!journaled)
        {
            // An announced arrival still reaches the operator, but no arrival - announced or allowed -
            // may be absorbed without a durable record. Failing the notification keeps it
            // unacknowledged: Guardian retries it and, if the journal stays unwritable, reports it
            // again on the next launch.
            throw new IOException("The alert journal could not be written; the arrival stays unacknowledged.",
                AlertJournal.LastWriteFailure);
        }
    }

    /// <summary>
    /// Records entries Guardian baselined because it could read their location for the first time.
    /// </summary>
    /// <remarks>
    /// Journalled, never a balloon (RA-03): these are not arrivals, and interrupting the operator for
    /// the sixty scheduled tasks Windows ships is the alert fatigue WS-70 removed. They are still not
    /// clean - one planted while its location was unreadable looks the same - so the record names
    /// them. A failed write fails the notice: Guardian retries it and keeps the entries out of the
    /// saved baseline, so the next launch reports them rather than knowing them silently.
    /// </remarks>
    private void OnGuardianCoverageGained(object? sender, PersistenceCoverageGainEventArgs e)
    {
        if (!AlertJournal.TryAppend(GuardianHost.CoverageGainAlert(e.Gain)))
        {
            throw new IOException("The alert journal could not be written; the coverage notice stays pending.",
                AlertJournal.LastWriteFailure);
        }
    }

    /// <summary>
    /// Announces the detections that arrived together as one balloon.
    /// </summary>
    /// <remarks>
    /// Guardian raised one balloon per new autostart entry, and an ordinary software installation
    /// writes several at once - a service, a scheduled task, a Run key, a COM registration. Six
    /// balloons in a few seconds for one act by the operator is not six times the information; it is
    /// the mechanism by which somebody learns to dismiss this product's alerts without reading them,
    /// and the alert that matters then arrives in the same shape as the five that did not.
    ///
    /// Unjournalled arrivals bypass this timer unless the separate decision queue is full.
    /// Overflows remain visible in health diagnostics and do not acknowledge journal delivery.
    /// </remarks>
    private void FlushGuardianBalloon(object? sender, EventArgs e)
    {
        _guardianBalloonTimer.Stop();
        if (_disposed || _pendingDetections.Count == 0)
        {
            return;
        }

        var batch = GuardianAlertBatcher.Describe(_pendingDetections);
        // A single arrival gets a decision window (Allow / Block / Decide later), BlockBlock-style. A
        // burst keeps the coalesced balloon, as does a single arrival once enough windows are open.
        if (batch.IsSingle && TryShowAlertWindow(batch.Single!))
        {
            _balloonAlert = _pendingAlert;
            _pendingDetections.Clear();
            return;
        }

        var body = batch.IsSingle
            ? $"{batch.Single!.Entry.Vector}/"
                + UntrustedDisplayText.Neutralize(batch.Single.Entry.Name) + " — "
                + Text[GuardianAlertBatcher.BalloonMessageKey(batch)]
            : string.Format(
                System.Globalization.CultureInfo.CurrentCulture,
                Text[GuardianAlertBatcher.BalloonMessageKey(batch)],
                batch.Count,
                batch.NotableCount);

        _balloonAlert = _pendingAlert;
        _pendingDetections.Clear();
        _trayIcon.ShowBalloonTip(
            5000,
            Text["GuardianBalloonTitle"],
            body,
            batch.IsNotable ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
    }

    /// <summary>
    /// Opens a decision window for one arrival. True when the arrival is now on screen (a new window,
    /// or the one already open for this item); false when the caller must fall back to the balloon.
    /// </summary>
    private bool TryShowAlertWindow(PersistenceEvent detection)
    {
        if (_openAlertWindows.ContainsKey(detection.Identity))
        {
            return true; // its window is already showing; a re-announcement needs no second one
        }
        if (_openAlertWindows.Count >= MaxOpenAlertWindows)
        {
            return false;
        }
        try
        {
            var window = new AlertWindow(detection.Entry, _alertPresenter);
            if (!_drainingGuardianDecisions)
            {
                window.SetPendingDecisions(_guardianDecisions.Count);
            }
            window.Closed += (_, _) =>
            {
                _openAlertWindows.Remove(detection.Identity);
                if (!_disposed && _guardianDecisions.Count > 0)
                {
                    Dispatcher.BeginInvoke(DrainGuardianDecisions);
                }
            };
            _openAlertWindows[detection.Identity] = window;
            window.Show();
            _guardianWindowsShown++;
            return true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException
                                     or UnauthorizedAccessException or System.Windows.Markup.XamlParseException)
        {
            // The decision queue keeps unjournalled entries. Other arrivals use a balloon.
            _guardianWindowFailures++;
            _openAlertWindows.Remove(detection.Identity);
            return false;
        }
    }

    private static LocalizationManager Text => LocalizationManager.Instance;

    private static Drawing.Icon? TryLoadApplicationIcon()
    {
        try
        {
            return string.IsNullOrWhiteSpace(Environment.ProcessPath)
                ? null
                : Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath);
        }
        catch (Exception ex) when (ex is ArgumentException or ExternalException or FileNotFoundException)
        {
            return null;
        }
    }
}

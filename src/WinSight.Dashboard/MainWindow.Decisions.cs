using System.IO;
using System.Windows;

using WinSight.Application;
using WinSight.AvMonitor;
using WinSight.Ransomware;
using WinSight.Response;

namespace WinSight.Dashboard;

/// <summary>The decision windows that follow a live detection.</summary>
public partial class MainWindow
{
    private readonly RansomwareWaveGate _ransomwareWaves = new();
    private readonly CancellationTokenSource _suspectSearch = new();
    private RansomwareWindow? _ransomwareWindow;
    private readonly CaptureDecision _captureDecision = new();
    private readonly CaptureWindowGate _captureGate = new();
    private readonly List<CaptureWindow> _captureWindows = [];

    /// <summary>
    /// Opens one window for a wave of detections, after looking for the program for up to a second. The
    /// notification has already gone out: this never delays it. Runs on the UI thread.
    /// </summary>
    private void OfferRansomwareDecision(RansomwareDetectedEventArgs detection, DateTimeOffset detectedAt)
    {
        if (!_ransomwareWaves.TryOpen(detection.Kind, DateTimeOffset.UtcNow))
        {
            _ransomwareWindow?.NoteAnotherDetection();
            return;
        }
        var attribution = _attribution;
        var recording = attribution?.Health.Running == true;
        var stop = _suspectSearch.Token;
        Task.Run(() =>
        {
            var search = FindSuspects(detection.Path, detectedAt, attribution, stop);
            Dispatcher.BeginInvoke(() => ShowRansomwareWindow(detection, search, recording));
        });
    }

    private static RansomwareSearch FindSuspects(
        string path, DateTimeOffset detectedAt, WinSight.Attribution.AttributionHost? attribution, CancellationToken stop)
    {
        try
        {
            var search = new RansomwareSuspectFinder(
                    new RestartManagerInspector(), new Win32ProcessInspector(), attribution is null ? null : attribution.Attribute)
                .Find(path, detectedAt.ToUniversalTime(), stop);
            if (search.JournalDetail is { } detail)
            {
                _ = AlertJournal.TryAppend(new SecurityAlert(DateTimeOffset.Now, "Ransomware", "Suspects", detail));
            }
            return search;
        }
        catch (Exception ex) when (!WinSight.NetMonitor.EtwFailure.IsCatastrophic(ex))
        {
            // A failed search must still open the window: the detection matters more than the name.
            return RansomwareSearch.Nothing;
        }
    }

    private void ShowRansomwareWindow(RansomwareDetectedEventArgs detection, RansomwareSearch search, bool recording)
    {
        if (_disposed)
        {
            return;
        }
        try
        {
            var window = new RansomwareWindow(new RansomwareIncident(search), detection.Kind, detection.Path, recording);
            window.Closed += (_, _) =>
            {
                _ransomwareWindow = null;
                _ransomwareWaves.Closed(DateTimeOffset.UtcNow);
            };
            _ransomwareWindow = window;
            window.Show();
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException
                                     or UnauthorizedAccessException or System.Windows.Markup.XamlParseException)
        {
            // The notification and the journal already carry the detection.
            _ransomwareWindow = null;
            _ransomwareWaves.Closed(DateTimeOffset.UtcNow);
        }
    }

    /// <summary>Opens the camera or microphone window, unless this application was just answered.</summary>
    private void OfferCaptureDecision(DeviceUsage usage, CaptureDeviceAlert alert)
    {
        if (!_captureGate.TryOpen(usage, DateTimeOffset.UtcNow))
        {
            return;
        }
        try
        {
            var window = new CaptureWindow(usage, alert, _captureDecision);
            window.Closed += (_, _) =>
            {
                _captureWindows.Remove(window);
                _captureGate.Closed(usage, DateTimeOffset.UtcNow);
            };
            _captureWindows.Add(window);
            window.Show();
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException
                                     or UnauthorizedAccessException or System.Windows.Markup.XamlParseException)
        {
            // The notification and the journal already carry the detection.
            _captureGate.Closed(usage, DateTimeOffset.UtcNow);
        }
    }

    /// <summary>False when the user chose to stay because a program would be left frozen.</summary>
    private bool ConfirmExitWithSuspendedPrograms()
    {
        if (_ransomwareWindow?.Suspended is not { Count: > 0 } suspended)
        {
            return true;
        }
        return System.Windows.MessageBox.Show(
            Text.Format("RansomwareExitSuspended", RansomwareWindow.Names(suspended)),
            "WinSight", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
    }

    private void CloseDecisionWindows()
    {
        _suspectSearch.Cancel();
        StopAskPolling();
        _ransomwareWindow?.ForceClose();
        foreach (var window in _captureWindows.ToList())
        {
            window.Close();
        }
    }
}

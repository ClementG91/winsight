using System.Diagnostics;
using System.Runtime.InteropServices;

using static WinSight.AvMonitor.MediaFoundationSensorInterop;

namespace WinSight.AvMonitor;

/// <summary>
/// Which processes are streaming from a camera now, from the Media Foundation sensor activity monitor.
/// Documented, read-only and available without elevation.
/// </summary>
/// <remarks>
/// <para>The monitor pushes reports; it does not answer a question. This source keeps the last report of
/// every camera and answers <see cref="Read"/> from that state, so it has to be started and kept running.
/// Measured on Windows 11 build 26300: with a camera already streaming (Windows Camera on a Phone Link
/// virtual camera), a report naming it and its process arrives soon after start, as Microsoft's documented
/// "is the camera in use" pattern expects; with no camera in use, none arrives until the next activity. A
/// one-shot reader therefore waits briefly with <see cref="WaitForReport"/>, and silence after that wait
/// means no camera is streaming.</para>
/// <para>A process that opens a camera without streaming (device enumeration does that) is reported with
/// <see cref="LiveCaptureSession.Capturing"/> false. A process that has exited and a camera that no longer
/// exists are dropped at read time, so a stop that was never reported cannot leave a camera "in use"
/// forever. Measured on the same build: a camera removed while apps streamed from it often sent none.</para>
/// </remarks>
public sealed class CameraSensorActivitySource : ILiveCaptureSource, IDisposable
{
    /// <summary>How long a one-shot reader gives a camera being started to be reported as streaming.</summary>
    private static readonly TimeSpan StreamingSettle = TimeSpan.FromMilliseconds(250);

    private readonly Lock _gate = new();
    private readonly Lock _startGate = new();
    private readonly Dictionary<string, IReadOnlyList<LiveCaptureSession>> _bySensor = new(StringComparer.OrdinalIgnoreCase);
    private readonly AutoResetEvent _changed = new(false);
    private readonly ManualResetEvent _reported = new(false);
    private readonly ManualResetEvent _streaming = new(false);
    private readonly Func<int, bool> _isRunning;
    private readonly Func<int, long?>? _processStart;
    private readonly Func<string, bool> _isPresent;
    private Callback? _callback;
    private IMFSensorActivityMonitor? _monitor;
    private bool _mfStarted;
    private bool _failed;
    private bool _inUse; // a camera was streaming at the last read
    private bool _disposed;

    private readonly bool _live;
    private bool _startedWithoutMonitor;

    public CameraSensorActivitySource()
        : this(IsRunning, live: true)
    {
    }

    /// <summary>A source that records when each process it sees started, so a reused pid is told apart.</summary>
    /// <param name="processStart">
    /// The start of a running process as a Windows file time (UTC), or null when it cannot be read. Called
    /// on the monitor's callback thread for each process a report names: it must stay cheap (no hashing).
    /// </param>
    public CameraSensorActivitySource(Func<int, long?> processStart)
        : this(IsRunning, live: true, processStart)
    {
    }

    /// <summary>A source fed only through <see cref="Apply"/>, for tests: Media Foundation is never touched.</summary>
    /// <param name="isPresent">Whether the camera behind a symbolic link still exists.</param>
    internal CameraSensorActivitySource(
        Func<int, bool> isRunning, bool live, Func<int, long?>? processStart = null, Func<string, bool>? isPresent = null)
    {
        _isRunning = isRunning;
        _isPresent = isPresent ?? (live ? CameraInterfacePresence.IsPresent : static _ => true);
        _processStart = processStart;
        _live = live;
    }

    public DeviceKind Kind => DeviceKind.Webcam;

    public CapabilityStore Store => CapabilityStore.CameraSensor;

    /// <summary>True while the monitor is running and every report so far could be read.</summary>
    public bool IsMonitoring
    {
        get
        {
            lock (_gate)
            {
                return (_monitor is not null || _startedWithoutMonitor) && !_failed && !_disposed;
            }
        }
    }

    /// <summary>Starts the monitor if it is not running. Returns false when Media Foundation cannot monitor here.</summary>
    /// <remarks>
    /// Media Foundation is called under a start lock of its own, not the state lock its callback takes:
    /// a report delivered while <c>Start</c> is still running must not wait for it.
    /// </remarks>
    public bool Start()
    {
        lock (_startGate)
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return false; // a read racing disposal is a source not read, not a crash
                }
                if (_monitor is not null || _startedWithoutMonitor)
                {
                    return true;
                }
                if (!_live)
                {
                    _startedWithoutMonitor = true;
                    return true;
                }
            }
            var monitor = InMultithreadedApartment(StartMonitor);
            lock (_gate)
            {
                if (monitor is null || _disposed)
                {
                    _failed = true;
                    if (monitor is not null)
                    {
                        _ = InMultithreadedApartment(() => StopAndRelease(monitor)); // disposed meanwhile: Dispose found no monitor to stop
                    }
                    return false;
                }
                _monitor = monitor;
                _failed = false;
                return true;
            }
        }
    }

    /// <summary>Starts Media Foundation and a running monitor; null when this machine cannot monitor.</summary>
    private IMFSensorActivityMonitor? StartMonitor()
    {
        try
        {
            if (!_mfStarted)
            {
                _mfStarted = MFStartup(MfVersion, MfStartupLite) >= 0;
            }
            _callback ??= new Callback(this);
            if (MFCreateSensorActivityMonitor(_callback, out var monitor) < 0)
            {
                return null;
            }
            if (monitor.Start() < 0)
            {
                Marshal.ReleaseComObject(monitor);
                return null;
            }
            return monitor;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException
                                     or COMException or InvalidCastException)
        {
            // Windows N editions ship without Media Foundation; there is then no camera monitor.
            return null;
        }
    }

    /// <summary>Stops and releases the monitor. Called in the multithreaded apartment; it never throws.</summary>
    private static bool StopAndRelease(IMFSensorActivityMonitor monitor)
    {
        try
        {
            _ = monitor.Stop(); // a failure means it is already stopped
        }
        catch (Exception ex) when (ex is COMException or InvalidCastException or InvalidComObjectException)
        {
            // Already gone.
        }
        try
        {
            Marshal.ReleaseComObject(monitor);
        }
        catch (Exception ex) when (ex is InvalidComObjectException or ArgumentException)
        {
            // Already released.
        }
        return true;
    }

    /// <summary>
    /// Runs a Media Foundation call in the multithreaded apartment, where the monitor is made and kept.
    /// </summary>
    /// <remarks>
    /// The monitor belongs to the apartment that made it. Made on a single-threaded (UI) thread it is cut
    /// off once that thread ends; made in the multithreaded apartment it cannot be reached from a UI
    /// thread. The dashboard starts it on its watch thread and disposes it on its UI thread, and v0.16.4's
    /// stop from there threw, which ended the dashboard's exit before its ETW session was closed. So every
    /// call that touches the monitor or Media Foundation's lifetime runs here: inline on a multithreaded
    /// thread, otherwise on a short-lived one this thread waits for.
    /// </remarks>
    private static T InMultithreadedApartment<T>(Func<T> work)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.MTA)
        {
            return work();
        }
        T result = default!;
        System.Runtime.ExceptionServices.ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                result = work();
            }
            catch (Exception ex)
            {
                failure = System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex);
            }
        })
        {
            IsBackground = true,
            Name = "WinSight camera monitor",
        };
        thread.SetApartmentState(ApartmentState.MTA);
        thread.Start();
        thread.Join();
        failure?.Throw();
        return result;
    }

    /// <summary>Waits up to <paramref name="timeout"/> for a first report, for a reader that looks once.</summary>
    /// <param name="timeout">How long to wait for a first report.</param>
    /// <param name="settle">How long a report that shows no streaming may still be followed by one that does.</param>
    /// <remarks>
    /// An app starting a camera is reported as holding it, then as streaming: 12 to 30 ms later, measured on
    /// Windows 11 build 26300. Some apps hold a camera without streaming for as long as they run, so the second
    /// wait is short.
    /// </remarks>
    public void WaitForReport(TimeSpan timeout, TimeSpan? settle = null)
    {
        if (_reported.WaitOne(timeout))
        {
            _streaming.WaitOne(settle ?? StreamingSettle);
        }
    }

    public LiveCaptureRead Read()
    {
        if (!Start())
        {
            return LiveCaptureRead.Unavailable;
        }
        KeyValuePair<string, IReadOnlyList<LiveCaptureSession>>[] reports;
        lock (_gate)
        {
            if (_failed)
            {
                return LiveCaptureRead.Unavailable;
            }
            reports = [.. _bySensor];
        }
        // Windows is asked outside the lock, so a report never waits for it.
        var gone = reports.Where(report => !_isPresent(report.Key)).ToArray();
        var sessions = reports.Except(gone).SelectMany(report => report.Value)
            .Where(session => _isRunning(session.ProcessId)).ToArray();
        lock (_gate)
        {
            foreach (var (sensor, processes) in gone)
            {
                // Unless a report replaced it meanwhile: the camera is back, and that report stands.
                if (_bySensor.TryGetValue(sensor, out var latest) && ReferenceEquals(latest, processes))
                {
                    _bySensor.Remove(sensor);
                }
            }
            _inUse = sessions.Any(session => session.Capturing);
        }
        return new LiveCaptureRead(sessions);
    }

    /// <summary>True while reports alone are enough to notice every change.</summary>
    /// <remarks>
    /// Not while a camera streams: neither its removal nor the death of the app using it is sure to be
    /// reported, so the watch keeps its fast poll until the use ends.
    /// </remarks>
    private bool ReportsAreEnough
    {
        get
        {
            lock (_gate)
            {
                return !_inUse && IsMonitoring;
            }
        }
    }

    /// <summary>A change signal over this source, for the watch loop. Disposing it leaves the source running.</summary>
    public IChangeSignal CreateChangeSignal() => new Signal(this);

    /// <summary>Applies one sensor report. Internal so the state handling can be tested without a camera.</summary>
    internal void Apply(string sensor, IReadOnlyList<LiveCaptureSession> processes)
    {
        lock (_gate)
        {
            if (processes.Count == 0)
            {
                _bySensor.Remove(sensor);
            }
            else
            {
                _bySensor[sensor] = processes;
            }
        }
        SetQuietly(_changed);
        if (processes.Any(process => process.Capturing))
        {
            SetQuietly(_streaming);
        }
        SetQuietly(_reported);
    }

    /// <summary>Records whether the last report could be read in full. A later good report recovers.</summary>
    internal void MarkReport(bool complete)
    {
        lock (_gate)
        {
            _failed = !complete;
        }
        SetQuietly(_changed);
    }

    private static bool IsRunning(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false; // no such process
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return true; // running but not openable: still a use
        }
    }

    private static void SetQuietly(EventWaitHandle handle)
    {
        try
        {
            handle.Set();
        }
        catch (ObjectDisposedException)
        {
            // A report that arrived during disposal.
        }
    }

    public void Dispose()
    {
        IMFSensorActivityMonitor? monitor;
        bool mfStarted;
        lock (_startGate) // after any Start in progress, so Media Foundation is not shut down under it
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }
                _disposed = true;
                monitor = _monitor;
                _monitor = null;
                mfStarted = _mfStarted;
            }
        }
        if (monitor is not null || mfStarted)
        {
            _ = InMultithreadedApartment(() =>
            {
                if (monitor is not null)
                {
                    StopAndRelease(monitor);
                }
                if (mfStarted)
                {
                    _ = MFShutdown(); // nothing to do on failure: the process keeps no Media Foundation work
                }
                return true;
            });
        }
        _changed.Dispose();
        _reported.Dispose();
        _streaming.Dispose();
    }

    /// <summary>The COM callback. It reads the report and never throws back into Media Foundation.</summary>
    /// <remarks>Internal so tests can hand it a managed report: every release goes through
    /// <see cref="ReleaseReport"/>, which leaves an object that is not a COM wrapper alone.</remarks>
    [ComVisible(true)]
    internal sealed class Callback(CameraSensorActivitySource owner) : IMFSensorActivitiesReportCallback
    {
        public int OnActivitiesReport(IMFSensorActivitiesReport report)
        {
            var complete = true;
            try
            {
                if (report.GetCount(out var count) < 0)
                {
                    complete = false;
                }
                else
                {
                    for (uint i = 0; i < count; i++)
                    {
                        if (report.GetActivityReport(i, out var sensor) < 0)
                        {
                            complete = false;
                            continue;
                        }
                        var link = ReadString((buffer, capacity) =>
                            (sensor.GetSymbolicLink(buffer, capacity, out var written), written));
                        var processes = Processes(sensor, owner._processStart, ref complete);
                        ReleaseReport(sensor);
                        if (link.Length == 0)
                        {
                            // Without its link the camera cannot be told from another: the report is
                            // incomplete (a gap) rather than one camera's state written over another's.
                            complete = false;
                            continue;
                        }
                        owner.Apply(link, processes);
                    }
                }
            }
            catch (Exception ex) when (ex is COMException or InvalidCastException or InvalidComObjectException)
            {
                complete = false;
            }
            owner.MarkReport(complete);
            return SOk;
        }

        private static List<LiveCaptureSession> Processes(
            IMFSensorActivityReport sensor, Func<int, long?>? processStart, ref bool complete)
        {
            var processes = new List<LiveCaptureSession>();
            if (sensor.GetProcessCount(out var count) < 0)
            {
                complete = false;
                return processes;
            }
            for (uint k = 0; k < count; k++)
            {
                if (sensor.GetProcessActivity(k, out var activity) < 0)
                {
                    complete = false;
                    continue;
                }
                if (activity.GetProcessId(out var processId) < 0 || activity.GetStreamingState(out var streaming) < 0)
                {
                    complete = false;
                }
                else
                {
                    var pid = unchecked((int)processId);
                    // Read as the report arrives, while the process it names is the one holding the pid.
                    processes.Add(new LiveCaptureSession(pid, streaming)
                    {
                        Start = processStart is null ? null : new ProcessStartBinding(StartOf(processStart, pid)),
                    });
                }
                ReleaseReport(activity);
            }
            return processes;
        }

        /// <summary>The start the caller reads, or null when it cannot: an observation is never dropped for it.</summary>
        private static long? StartOf(Func<int, long?> processStart, int processId)
        {
            try
            {
                return processStart(processId);
            }
            catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                return null;
            }
        }

        private static void ReleaseReport(object report)
        {
            if (Marshal.IsComObject(report))
            {
                Marshal.ReleaseComObject(report);
            }
        }
    }

    private sealed class Signal(CameraSensorActivitySource source) : IChangeSignal
    {
        public bool IsObserving => source.ReportsAreEnough;

        public WaitHandle? Start() => source.Start() ? source._changed : null;

        public void Dispose()
        {
            // The source belongs to its owner and keeps monitoring between watch runs.
        }
    }
}

using System.Runtime.InteropServices;

using Xunit;

using static WinSight.AvMonitor.MediaFoundationSensorInterop;

namespace WinSight.AvMonitor.Tests;

/// <summary>
/// The camera source keeps the last Media Foundation report of each camera; these tests feed reports
/// directly, so no camera and no Media Foundation are needed.
/// </summary>
public sealed class CameraSensorActivitySourceTests
{
    private const string FrontCamera = @"\\?\usb#vid_0000&pid_0001#front";
    private const string VirtualCamera = @"\\?\swd#vcamdevapi#phone";

    [Fact]
    public void NothingReportedYetReadsAsNoUseNotAsAFailure()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);

        var read = source.Read();

        Assert.False(read.Failed);
        Assert.Empty(read.Sessions);
        Assert.True(source.IsMonitoring);
    }

    [Fact]
    public void TheLastReportOfEachCameraIsWhatIsRead()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: true)]);
        source.Apply(VirtualCamera, [new LiveCaptureSession(20, Capturing: false)]);
        source.Apply(FrontCamera, [new LiveCaptureSession(11, Capturing: true)]);

        var read = source.Read();

        Assert.Equal(
            [new LiveCaptureSession(11, true), new LiveCaptureSession(20, false)],
            read.Sessions.OrderBy(s => s.ProcessId));
    }

    [Fact]
    public void AReportWithNoProcessReleasesTheCamera()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: true)]);

        source.Apply(FrontCamera, []);

        Assert.Empty(source.Read().Sessions);
    }

    [Fact]
    public void AReportRecordsWhenTheProcessItNamesStarted()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false, processStart: pid => pid * 1000L);
        var callback = new CameraSensorActivitySource.Callback(source);

        callback.OnActivitiesReport(new FakeReport(new FakeSensor(FrontCamera, new FakeProcess(10, streaming: true))));

        Assert.Equal(new ProcessStartBinding(10_000), Assert.Single(source.Read().Sessions).Start);
    }

    [Fact]
    public void AStartThatCannotBeReadIsKeptAsUnknownNotLeftOut()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false, processStart: _ => null);
        var callback = new CameraSensorActivitySource.Callback(source);

        callback.OnActivitiesReport(new FakeReport(new FakeSensor(FrontCamera, new FakeProcess(10, streaming: true))));

        Assert.Equal(new ProcessStartBinding(null), Assert.Single(source.Read().Sessions).Start);
    }

    [Fact]
    public void ALaterReportForTheSamePidRecordsTheNewProcess()
    {
        var start = 100L;
        using var source = new CameraSensorActivitySource(_ => true, live: false, processStart: _ => start);
        var callback = new CameraSensorActivitySource.Callback(source);
        callback.OnActivitiesReport(new FakeReport(new FakeSensor(FrontCamera, new FakeProcess(10, streaming: true))));

        start = 200; // the first process exited without a report; another got its pid and opened the camera
        callback.OnActivitiesReport(new FakeReport(new FakeSensor(FrontCamera, new FakeProcess(10, streaming: true))));

        Assert.Equal(new ProcessStartBinding(200), Assert.Single(source.Read().Sessions).Start);
    }

    [Fact]
    public void AProcessThatHasExitedIsNotStillUsingTheCamera()
    {
        // A stop Media Foundation never reported must not leave the camera "in use" forever.
        using var source = new CameraSensorActivitySource(pid => pid != 10, live: false);
        source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: true), new LiveCaptureSession(12, Capturing: true)]);

        Assert.Equal(12, Assert.Single(source.Read().Sessions).ProcessId);
    }

    [Fact]
    public void ACameraThatIsGoneIsNotStillInUseByAnAppThatStaysOpen()
    {
        // Measured on Windows 11 build 26300: a camera removed while three apps streamed from it sent no
        // closing report, and each app was shown as using it until the app itself was closed.
        var present = true;
        using var source = new CameraSensorActivitySource(_ => true, live: false, isPresent: link => link != VirtualCamera || present);
        source.Apply(VirtualCamera, [new LiveCaptureSession(10, Capturing: true)]);
        source.Apply(FrontCamera, [new LiveCaptureSession(12, Capturing: true)]);
        Assert.Equal(2, source.Read().Sessions.Count);

        present = false;

        var read = source.Read();
        Assert.False(read.Failed);
        Assert.Equal(12, Assert.Single(read.Sessions).ProcessId);
    }

    [Fact]
    public void ACameraThatComesBackIsNotInUseUntilItIsReportedAgain()
    {
        var present = true;
        using var source = new CameraSensorActivitySource(_ => true, live: false, isPresent: _ => present);
        source.Apply(VirtualCamera, [new LiveCaptureSession(10, Capturing: true)]);
        present = false;
        Assert.Empty(source.Read().Sessions);

        present = true;
        Assert.Empty(source.Read().Sessions);

        source.Apply(VirtualCamera, [new LiveCaptureSession(10, Capturing: true)]);
        Assert.Single(source.Read().Sessions);
    }

    [Fact]
    public void AStreamingCameraKeepsTheWatchOnItsFastPoll()
    {
        // Neither the removal of a camera nor the death of the app using it is sure to send a report, so
        // the signal cannot vouch that nothing changes while a camera streams.
        var present = true;
        using var source = new CameraSensorActivitySource(_ => true, live: false, isPresent: _ => present);
        using var signal = source.CreateChangeSignal();
        signal.Start();

        source.Apply(VirtualCamera, [new LiveCaptureSession(10, Capturing: false)]);
        source.Read();
        Assert.True(signal.IsObserving); // opened without streaming: nothing to lose sight of

        source.Apply(VirtualCamera, [new LiveCaptureSession(10, Capturing: true)]);
        source.Read();
        Assert.False(signal.IsObserving);
        Assert.True(source.IsMonitoring); // the source itself is healthy

        present = false;
        source.Read();
        Assert.True(signal.IsObserving);
    }

    [Fact]
    public void OnlyACameraWindowsSaysIsGoneCountsAsGone()
    {
        Assert.True(CameraInterfacePresence.IsPresent(result: 0, enabled: true));
        Assert.False(CameraInterfacePresence.IsPresent(result: 0, enabled: false));
        Assert.False(CameraInterfacePresence.IsPresent(CameraInterfacePresence.NoSuchDeviceInterface, enabled: false));
        // Any other failure says nothing about the camera: a use in progress is never hidden for it.
        Assert.True(CameraInterfacePresence.IsPresent(result: 0x13, enabled: false));
    }

    [Fact]
    public void WindowsIsAskedAboutTheLinkItself()
    {
        Assert.False(CameraInterfacePresence.IsPresent(
            @"\\?\SWD#VCAMDEVAPI#WINSIGHTTEST#{e5323777-f976-4f5b-9b55-b94699c46e44}\{FCEBBA03-9D13-4C13-9940-CC84FCD132D1}"));
    }

    [Fact]
    public void AnUnreadableReportIsAFailureUntilAReadableOneArrives()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: true)]);

        source.MarkReport(complete: false);
        Assert.True(source.Read().Failed);
        Assert.False(source.IsMonitoring);

        source.MarkReport(complete: true);
        Assert.False(source.Read().Failed);
        Assert.True(source.IsMonitoring);
    }

    [Fact]
    public void AReportWakesTheChangeSignal()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        using var signal = source.CreateChangeSignal();
        var wake = signal.Start();
        Assert.NotNull(wake);
        Assert.True(signal.IsObserving);

        source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: true)]);

        Assert.True(wake.WaitOne(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void AFirstReportEndsTheWaitOfAOneShotReader()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: true)]);

        var waited = System.Diagnostics.Stopwatch.StartNew();
        source.WaitForReport(TimeSpan.FromSeconds(10));

        Assert.True(waited.Elapsed < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void AReportWithoutStreamingDoesNotEndTheWaitBeforeTheStreamingOne()
    {
        // Measured on Windows 11 build 26300: an app starting a camera is reported as holding it first and
        // as streaming 12 to 30 ms later. A one-shot `av` that stopped at the first report missed it.
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: false)]);
        var reporter = new Thread(() =>
        {
            Thread.Sleep(100);
            source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: true)]);
        })
        { IsBackground = true };

        reporter.Start();
        source.WaitForReport(TimeSpan.FromSeconds(20), settle: TimeSpan.FromSeconds(20));

        Assert.True(Assert.Single(source.Read().Sessions).Capturing);
        Assert.True(reporter.Join(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public void ACameraHeldWithoutStreamingDoesNotCostTheWholeWait()
    {
        // Phone Link holds its own virtual camera without streaming for as long as it runs.
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        source.Apply(VirtualCamera, [new LiveCaptureSession(10, Capturing: false)]);

        var waited = System.Diagnostics.Stopwatch.StartNew();
        source.WaitForReport(TimeSpan.FromSeconds(30), settle: TimeSpan.FromMilliseconds(50));

        Assert.True(waited.Elapsed < TimeSpan.FromSeconds(15));
    }

    [Fact]
    public void DisposingTheChangeSignalLeavesTheSourceMonitoring()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        var signal = source.CreateChangeSignal();
        signal.Start();

        signal.Dispose();

        Assert.True(source.IsMonitoring);
    }

    [Fact]
    public void AReadAfterDisposalIsASourceNotReadNotACrash()
    {
        var source = new CameraSensorActivitySource(_ => true, live: false);
        source.Dispose();

        Assert.True(source.Read().Failed);
        Assert.False(source.Start());
    }

    [Fact]
    public void AnUnterminatedLinkIsReadNoFurtherThanItsBuffer()
    {
        var link = MediaFoundationSensorInterop.ReadString((buffer, capacity) =>
        {
            for (var i = 0; i < capacity; i++)
            {
                Marshal.WriteInt16(buffer, i * sizeof(char), 'x');
            }
            return (0, capacity);
        });

        Assert.Equal(512, link.Length);
    }

    [Fact]
    public void ALinkCallThatWritesNothingOrFailsReadsAsEmpty()
    {
        Assert.Equal(string.Empty, MediaFoundationSensorInterop.ReadString((_, _) => (0, 0)));
        Assert.Equal(string.Empty, MediaFoundationSensorInterop.ReadString((buffer, _) =>
        {
            Marshal.WriteInt16(buffer, 'x');
            return (unchecked((int)0x80004005), 0);
        }));
    }

    [Fact]
    public void AReportNamesEachCameraWithTheProcessesUsingIt()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        var callback = new CameraSensorActivitySource.Callback(source);

        var hr = callback.OnActivitiesReport(new FakeReport(
            new FakeSensor(FrontCamera, new FakeProcess(10, streaming: true)),
            new FakeSensor(VirtualCamera, new FakeProcess(20, streaming: false))));

        Assert.Equal(0, hr);
        var read = source.Read();
        Assert.False(read.Failed);
        Assert.Equal(
            [new LiveCaptureSession(10, true), new LiveCaptureSession(20, false)],
            read.Sessions.OrderBy(s => s.ProcessId));
    }

    [Fact]
    public void AReportWithoutProcessesForACameraReleasesIt()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        var callback = new CameraSensorActivitySource.Callback(source);
        callback.OnActivitiesReport(new FakeReport(new FakeSensor(FrontCamera, new FakeProcess(10, streaming: true))));

        callback.OnActivitiesReport(new FakeReport(new FakeSensor(FrontCamera)));

        var read = source.Read();
        Assert.False(read.Failed);
        Assert.Empty(read.Sessions);
    }

    [Fact]
    public void ACameraWhoseLinkCannotBeReadIsAGapNotAnotherCamerasState()
    {
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        var callback = new CameraSensorActivitySource.Callback(source);

        callback.OnActivitiesReport(new FakeReport(new FakeSensor(string.Empty, new FakeProcess(10, streaming: true))));

        Assert.True(source.Read().Failed);
        source.MarkReport(complete: true);
        Assert.Empty(source.Read().Sessions); // the camera with no link was never recorded
    }

    [Fact]
    public void ACameraAlreadyStreamingWhenAOneShotReadStartsIsReportedWithItsProcess()
    {
        // Measured on Windows 11 build 26300 (Windows Camera streaming from a Phone Link virtual camera):
        // the monitor sends a report naming the camera soon after it starts, which a one-shot `av` waits for.
        const string Camera = "Microsoft.WindowsCamera_8wekyb3d8bbwe";
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        var callback = new CameraSensorActivitySource.Callback(source);
        var resolver = new OneProcessResolver(10016, new CaptureProcessIdentity(@"C:\Program Files\WindowsApps\WindowsCamera.exe", Camera));

        Assert.True(source.Start());
        // A dedicated thread, like Media Foundation's own callback thread: a pool task can wait seconds
        // for admission on a loaded runner, which would time the wait out without testing it.
        var reporter = new Thread(() =>
        {
            Thread.Sleep(100);
            callback.OnActivitiesReport(new FakeReport(new FakeSensor(VirtualCamera, new FakeProcess(10016, streaming: true))));
        });
        reporter.IsBackground = true;
        var waited = System.Diagnostics.Stopwatch.StartNew();
        reporter.Start();
        source.WaitForReport(TimeSpan.FromSeconds(10));
        waited.Stop();
        Assert.True(reporter.Join(TimeSpan.FromSeconds(10)));
        var read = new LiveCaptureReader([source], resolver).ReadWithProvenance();

        Assert.True(waited.Elapsed < TimeSpan.FromSeconds(5)); // the report ended the wait, not the timeout
        var usage = Assert.Single(read.Items);
        Assert.Equal((DeviceKind.Webcam, Camera, true, (int?)10016), (usage.Kind, usage.App, usage.Active, usage.ProcessId));
        Assert.True(read.IsComplete);
    }

    public static TheoryData<string> IncompleteReports => ["count", "sensor", "processCount", "activity", "pid", "streaming", "throws"];

    [Theory]
    [MemberData(nameof(IncompleteReports))]
    public void AReportThatCannotBeReadInFullIsAFailureNeverAnException(string failing)
    {
        const int EFail = unchecked((int)0x80004005);
        using var source = new CameraSensorActivitySource(_ => true, live: false);
        var callback = new CameraSensorActivitySource.Callback(source);
        var process = new FakeProcess(10, streaming: true)
        {
            ActivityResult = failing == "activity" ? EFail : 0,
            PidResult = failing == "pid" ? EFail : 0,
            StreamingResult = failing == "streaming" ? EFail : 0,
        };
        var sensor = new FakeSensor(FrontCamera, process)
        {
            ReportResult = failing == "sensor" ? EFail : 0,
            ProcessCountResult = failing == "processCount" ? EFail : 0,
        };
        var report = new FakeReport(sensor)
        {
            CountResult = failing == "count" ? EFail : 0,
            Throws = failing == "throws",
        };

        var hr = callback.OnActivitiesReport(report);

        Assert.Equal(0, hr); // nothing is thrown back into Media Foundation
        Assert.True(source.Read().Failed);
        Assert.False(source.IsMonitoring);
    }

    [Theory]
    [InlineData(unchecked((int)0x80070005))] // E_ACCESSDENIED, mapped by the framework to UnauthorizedAccessException
    [InlineData(unchecked((int)0x80004003))] // E_POINTER, mapped to NullReferenceException
    [InlineData(unchecked((int)0x80070057))] // E_INVALIDARG, mapped to ArgumentException
    public void EveryFailedCoreAudioCallIsAFailureTheSourcesHandle(int hr)
    {
        var thrown = Record.Exception(() => CoreAudioInterop.Check(hr));

        Assert.True(CoreAudioInterop.IsFailure(thrown!));
        Assert.Equal(hr, thrown!.HResult);
    }

    // Managed stand-ins for the Media Foundation report objects. Each method returns the HRESULT it was
    // given, so a test can fail exactly one call of the report.
    private sealed class FakeReport(params FakeSensor[] sensors) : IMFSensorActivitiesReport
    {
        public int CountResult { get; init; }

        public bool Throws { get; init; }

        public int GetCount(out uint count)
        {
            if (Throws)
            {
                throw new ReportGoneException();
            }
            count = (uint)sensors.Length;
            return CountResult;
        }

        public int GetActivityReport(uint index, out IMFSensorActivityReport report)
        {
            report = sensors[index];
            return sensors[index].ReportResult;
        }
    }

    private sealed class OneProcessResolver(int processId, CaptureProcessIdentity identity) : ICaptureProcessResolver
    {
        public CaptureProcessIdentity? Resolve(int id) => id == processId ? identity : null;
    }

    private sealed class ReportGoneException() : COMException("The report went away.", unchecked((int)0x80004005));

    private sealed class FakeSensor(string link, params FakeProcess[] processes) : IMFSensorActivityReport
    {
        public int ReportResult { get; init; }

        public int ProcessCountResult { get; init; }

        public int GetFriendlyName(IntPtr buffer, uint capacity, out uint written)
        {
            written = 0;
            return 0;
        }

        public int GetSymbolicLink(IntPtr buffer, uint capacity, out uint written)
        {
            var chars = (link + "\0").ToCharArray();
            Marshal.Copy(chars, 0, buffer, chars.Length);
            written = (uint)chars.Length;
            return 0;
        }

        public int GetProcessCount(out uint count)
        {
            count = (uint)processes.Length;
            return ProcessCountResult;
        }

        public int GetProcessActivity(uint index, out IMFSensorProcessActivity activity)
        {
            activity = processes[index];
            return processes[index].ActivityResult;
        }
    }

    private sealed class FakeProcess(uint processId, bool streaming) : IMFSensorProcessActivity
    {
        public int ActivityResult { get; init; }

        public int PidResult { get; init; }

        public int StreamingResult { get; init; }

        public int GetProcessId(out uint id)
        {
            id = processId;
            return PidResult;
        }

        public int GetStreamingState(out bool state)
        {
            state = streaming;
            return StreamingResult;
        }
    }
}

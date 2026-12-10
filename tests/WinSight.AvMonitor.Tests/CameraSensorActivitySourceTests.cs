using System.Runtime.InteropServices;

using Xunit;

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
    public void AProcessThatHasExitedIsNotStillUsingTheCamera()
    {
        // A stop Media Foundation never reported must not leave the camera "in use" forever.
        using var source = new CameraSensorActivitySource(pid => pid != 10, live: false);
        source.Apply(FrontCamera, [new LiveCaptureSession(10, Capturing: true), new LiveCaptureSession(12, Capturing: true)]);

        Assert.Equal(12, Assert.Single(source.Read().Sessions).ProcessId);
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
}

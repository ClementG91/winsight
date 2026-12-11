using Xunit;

using static WinSight.AvMonitor.CoreAudioInterop;
using static WinSight.AvMonitor.Tests.CoreAudioFakes;

namespace WinSight.AvMonitor.Tests;

/// <summary>
/// The microphone source and its change signal over managed Core Audio stand-ins: the real reading and
/// registration logic runs, no audio device is needed.
/// </summary>
public sealed class AudioSessionSourceTests
{
    private static readonly TimeSpan NoTimedRescan = TimeSpan.FromHours(1);

    private static Func<List<(string Id, IAudioSessionManager2 Manager)>> Endpoints(params Endpoint[] endpoints) =>
        () => [.. endpoints.Select((e, i) => ($"endpoint-{i}", (IAudioSessionManager2)e))];

    [Fact]
    public void EachCaptureSessionIsReadWithItsOwnerAndWhetherItRecords()
    {
        var source = new AudioCaptureSessionSource(Endpoints(
            new Endpoint(new Session("a", 42, active: true), new Session("b", 7, active: false)),
            new Endpoint(new Session("c", 9, active: true))));

        var read = source.Read();

        Assert.False(read.Failed);
        Assert.Equal(
            [new LiveCaptureSession(7, false), new LiveCaptureSession(9, true), new LiveCaptureSession(42, true)],
            read.Sessions.OrderBy(s => s.ProcessId));
    }

    [Fact]
    public void TheSystemSoundsSessionIsNotAUse()
    {
        var source = new AudioCaptureSessionSource(Endpoints(
            new Endpoint(new Session("sys", 4, active: true) { SystemSounds = true })));

        Assert.Empty(source.Read().Sessions);
    }

    [Fact]
    public void ASessionSharedByProcessesIsNotBlamedOnOne()
    {
        var source = new AudioCaptureSessionSource(Endpoints(
            new Endpoint(new Session("shared", 1234, active: true) { ProcessIdResult = AudclntSNoSingleProcess })));

        Assert.Equal(0, Assert.Single(source.Read().Sessions).ProcessId);
    }

    [Fact]
    public void NoCaptureEndpointReadsAsNoUseNotAsAFailure()
    {
        var read = new AudioCaptureSessionSource(Endpoints()).Read();

        Assert.False(read.Failed);
        Assert.Empty(read.Sessions);
    }

    [Fact]
    public void ASessionThatCannotBeReadIsAFailureNotSilence()
    {
        var source = new AudioCaptureSessionSource(Endpoints(
            new Endpoint(new Session("a", 42) { StateResult = EFail })));

        Assert.True(source.Read().Failed);
    }

    [Fact]
    public void AnEndpointWhoseSessionsCannotBeListedIsAFailure()
    {
        var source = new AudioCaptureSessionSource(Endpoints(new Endpoint { EnumeratorResult = EFail }));

        Assert.True(source.Read().Failed);
    }

    [Fact]
    public void EndpointsThatCannotBeListedAreAFailure()
    {
        var source = new AudioCaptureSessionSource(() => throw new CoreAudioCallException(EFail));

        Assert.True(source.Read().Failed);
    }

    [Fact]
    public void StartingObservesEveryEndpointAndSessionAndReadsOnceMore()
    {
        var session = new Session("a", 42);
        var endpoint = new Endpoint(session);
        using var signal = new AudioSessionChangeSignal(Endpoints(endpoint), NoTimedRescan);

        var wake = signal.Start();

        Assert.NotNull(wake);
        Assert.True(signal.IsObserving);
        Assert.NotNull(endpoint.Registered);
        Assert.NotNull(session.Registered);
        // The first arming wakes the watch: a session that started before it was observed sends no state change.
        Assert.True(wake.WaitOne(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void ANewSessionIsObservedOnceItsCreationIsNotified()
    {
        var endpoint = new Endpoint();
        using var signal = new AudioSessionChangeSignal(Endpoints(endpoint), NoTimedRescan);
        var wake = signal.Start()!;
        var session = new Session("late", 42);
        endpoint.Add(session);

        endpoint.Registered!.OnSessionCreated(IntPtr.Zero);

        Assert.True(wake.WaitOne(TimeSpan.FromSeconds(5)));
        Assert.True(Eventually(() => session.Registered is not null));
        Assert.True(signal.IsObserving);
    }

    [Fact]
    public void AStateChangeWakesTheWatchButAVolumeOrNameChangeDoesNot()
    {
        var session = new Session("a", 42);
        using var signal = new AudioSessionChangeSignal(Endpoints(new Endpoint(session)), NoTimedRescan);
        var wake = signal.Start()!;
        wake.WaitOne(TimeSpan.FromSeconds(5)); // the read-once-more of the first arming
        var events = session.Registered!;

        Assert.Equal(0, events.OnSimpleVolumeChanged(0.5f, 0, IntPtr.Zero));
        Assert.Equal(0, events.OnChannelVolumeChanged(2, IntPtr.Zero, 0, IntPtr.Zero));
        Assert.Equal(0, events.OnDisplayNameChanged(IntPtr.Zero, IntPtr.Zero));
        Assert.Equal(0, events.OnIconPathChanged(IntPtr.Zero, IntPtr.Zero));
        Assert.Equal(0, events.OnGroupingParamChanged(IntPtr.Zero, IntPtr.Zero));
        Assert.False(wake.WaitOne(TimeSpan.FromMilliseconds(200)));

        Assert.Equal(0, events.OnStateChanged(AudioSessionStateActive));
        Assert.True(wake.WaitOne(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void ASessionThatEndedIsNoLongerObserved()
    {
        var session = new Session("a", 42);
        var endpoint = new Endpoint(session);
        using var signal = new AudioSessionChangeSignal(Endpoints(endpoint), NoTimedRescan);
        signal.Start();
        var events = session.Registered!;
        endpoint.Remove(session);

        events.OnSessionDisconnected(0);

        Assert.True(Eventually(() => session.Unregistrations == 1));
        Assert.Null(session.Registered);
        Assert.True(signal.IsObserving);
    }

    [Fact]
    public void AChangedSetOfMicrophonesStartsOver()
    {
        var first = new Endpoint();
        var second = new Endpoint();
        var current = first;
        using var signal = new AudioSessionChangeSignal(
            () => [(current == first ? "first" : "second", current)], NoTimedRescan);
        signal.Start();
        current = second;

        first.Registered!.OnSessionCreated(IntPtr.Zero);

        Assert.True(Eventually(() => second.Registered is not null));
        Assert.Equal(1, first.Unregistrations);
        Assert.True(signal.IsObserving);
    }

    [Fact]
    public void ATimedRescanFindsAMicrophonePluggedInLater()
    {
        var plugged = new Endpoint();
        var endpoints = new List<Endpoint>();
        using var signal = new AudioSessionChangeSignal(
            () =>
            {
                lock (endpoints)
                {
                    return [.. endpoints.Select((e, i) => ($"endpoint-{i}", (IAudioSessionManager2)e))];
                }
            },
            TimeSpan.FromMilliseconds(20));
        signal.Start();

        lock (endpoints)
        {
            endpoints.Add(plugged);
        }

        Assert.True(Eventually(() => plugged.Registered is not null));
    }

    [Fact]
    public void ASessionThatCannotBeObservedMeansTheSignalCannotVouch()
    {
        var endpoint = new Endpoint(new Session("a", 42) { RegisterResult = EFail });
        using var signal = new AudioSessionChangeSignal(Endpoints(endpoint), NoTimedRescan);

        Assert.NotNull(signal.Start());

        Assert.False(signal.IsObserving);
        Assert.Equal(1, endpoint.Unregistrations); // what was armed is let go
    }

    [Fact]
    public void ASessionWithoutAnIdentifierIsSkipped()
    {
        var unnamed = new Session("a", 42) { InstanceResult = EFail };
        using var signal = new AudioSessionChangeSignal(Endpoints(new Endpoint(unnamed)), NoTimedRescan);

        signal.Start();

        Assert.True(signal.IsObserving);
        Assert.Null(unnamed.Registered);
    }

    [Fact]
    public void MicrophonesThatCannotBeListedLeaveTheSignalNotObserving()
    {
        using var signal = new AudioSessionChangeSignal(
            () => throw new CoreAudioCallException(EFail), NoTimedRescan);

        Assert.NotNull(signal.Start());

        Assert.False(signal.IsObserving);
    }

    [Fact]
    public void AnUnexpectedErrorStopsVouchingInsteadOfEndingTheProcess()
    {
        using var signal = new AudioSessionChangeSignal(
            () => throw new InvalidOperationException("unexpected"), NoTimedRescan);

        Assert.NotNull(signal.Start());

        Assert.False(signal.IsObserving);
    }

    [Fact]
    public void DisposingLetsGoOfEverySessionAndEndpoint()
    {
        var session = new Session("a", 42) { ThrowsOnUnregister = true };
        var endpoint = new Endpoint(session);
        var signal = new AudioSessionChangeSignal(Endpoints(endpoint), NoTimedRescan);
        signal.Start();

        signal.Dispose();
        signal.Dispose(); // a second dispose is harmless

        Assert.Equal(1, session.Unregistrations);
        Assert.Equal(1, endpoint.Unregistrations);
        Assert.False(signal.IsObserving);
        Assert.Throws<ObjectDisposedException>(() => signal.Start());
    }

    [Fact]
    public void ACallbackAfterDisposalIsIgnored()
    {
        var session = new Session("a", 42);
        var endpoint = new Endpoint(session);
        var signal = new AudioSessionChangeSignal(Endpoints(endpoint), NoTimedRescan);
        signal.Start();
        var created = endpoint.Registered!;
        var events = session.Registered!;
        signal.Dispose();

        Assert.Equal(0, created.OnSessionCreated(IntPtr.Zero));
        Assert.Equal(0, events.OnStateChanged(AudioSessionStateActive));
    }
}

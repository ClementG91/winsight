using WinSight.Core;

using Xunit;

namespace WinSight.AvMonitor.Tests;

/// <summary>
/// The live sources that replace the consent store on Windows 11 builds that no longer write it.
/// </summary>
public sealed class LiveCaptureTests
{
    private static readonly DateTime Now = new(2026, 12, 10, 9, 0, 0, DateTimeKind.Utc);
    private const string Recorder = @"C:\Tools\recorder.exe";
    private const string StoreApp = "Contoso.Recorder_8wekyb3d8bbwe";

    // ---- LiveCaptureReader ------------------------------------------------------------------

    [Fact]
    public void ACapturingDesktopProcessBecomesAnActiveUsageKeyedByItsImage()
    {
        var mic = new FakeSource(DeviceKind.Microphone, CapabilityStore.AudioSession, new LiveCaptureSession(42, Capturing: true));
        var resolver = new FakeResolver { [42] = new(Recorder, null) };

        var read = new LiveCaptureReader([mic], resolver, () => Now).ReadWithProvenance();

        var usage = Assert.Single(read.Items);
        Assert.Equal((DeviceKind.Microphone, Recorder, false, true), (usage.Kind, usage.App, usage.Packaged, usage.Active));
        Assert.Equal(CapabilityStore.AudioSession, usage.Store);
        Assert.Equal(42, usage.ProcessId);
        Assert.Equal(Now, usage.LastStart);
        Assert.Null(usage.LastStop);
        Assert.True(read.IsComplete);
    }

    [Fact]
    public void APackagedProcessIsKeyedByItsPackageFamilyLikeTheConsentStore()
    {
        var camera = new FakeSource(DeviceKind.Webcam, CapabilityStore.CameraSensor, new LiveCaptureSession(7, Capturing: true));
        var resolver = new FakeResolver { [7] = new(@"C:\Program Files\WindowsApps\Contoso\rec.exe", StoreApp) };

        var usage = Assert.Single(new LiveCaptureReader([camera], resolver, () => Now).ReadWithProvenance().Items);

        Assert.Equal((StoreApp, true), (usage.App, usage.Packaged));
    }

    [Fact]
    public void AnOpenedButNotCapturingDeviceIsNotAUse()
    {
        // Measured on a desktop: Discord and Phone Link open the virtual camera every five minutes
        // without ever streaming. Reporting that as camera use would be a false alarm.
        var camera = new FakeSource(DeviceKind.Webcam, CapabilityStore.CameraSensor, new LiveCaptureSession(7, Capturing: false));
        var resolver = new FakeResolver { [7] = new(Recorder, null) };

        var read = new LiveCaptureReader([camera], resolver, () => Now).ReadWithProvenance();

        Assert.Empty(read.Items);
        Assert.True(read.IsComplete);
    }

    [Fact]
    public void AFailedSourceIsAGapForItsWholeStoreNeverAnEmptyRead()
    {
        var mic = new FakeSource(DeviceKind.Microphone, CapabilityStore.AudioSession) { Failing = true };

        var read = new LiveCaptureReader([mic], new FakeResolver(), () => Now).ReadWithProvenance();

        Assert.False(read.IsComplete);
        Assert.Equal(new CapabilityGap(DeviceKind.Microphone, CapabilityStore.AudioSession), Assert.Single(read.Gaps));
        Assert.True(read.MayHide(DeviceKind.Microphone, CapabilityStore.AudioSession, Recorder, false));
    }

    [Fact]
    public void AProcessThatCannotBeResolvedIsStillReportedByItsPid()
    {
        // The device is in use: hiding the use because its process could not be named would be worse.
        var mic = new FakeSource(DeviceKind.Microphone, CapabilityStore.AudioSession, new LiveCaptureSession(99, Capturing: true));

        var usage = Assert.Single(new LiveCaptureReader([mic], new FakeResolver(), () => Now).ReadWithProvenance().Items);

        Assert.Equal(LiveCaptureReader.UnidentifiedApp(99), usage.App);
        Assert.Equal(99, usage.ProcessId);
        Assert.True(usage.Active);
    }

    // A camera report is kept for as long as the camera is in use, by pid. A pid is given to another
    // process once its owner exits; the start time seen with the report tells them apart.

    [Theory]
    [InlineData(@"C:\Tools\other.exe")] // the pid now belongs to an unrelated program
    [InlineData(Recorder)] // the same program, started again under the same pid
    public void APidNowHeldByAnotherProcessIsNotTheOneSeenCapturing(string imageNow)
    {
        var camera = new FakeSource(DeviceKind.Webcam, CapabilityStore.CameraSensor,
            new LiveCaptureSession(10, Capturing: true) { Start = new ProcessStartBinding(100) });
        var resolver = new FakeResolver { [10] = new(imageNow, null) { StartTicks = 200 } };

        var read = new LiveCaptureReader([camera], resolver, () => Now).ReadWithProvenance();

        Assert.Empty(read.Items);
        Assert.True(read.IsComplete);
    }

    [Fact]
    public void TheProcessSeenCapturingIsNamedWhileItStillHoldsItsPid()
    {
        var camera = new FakeSource(DeviceKind.Webcam, CapabilityStore.CameraSensor,
            new LiveCaptureSession(10, Capturing: true) { Start = new ProcessStartBinding(100) });
        var resolver = new FakeResolver { [10] = new(Recorder, null) { StartTicks = 100 } };

        var usage = Assert.Single(new LiveCaptureReader([camera], resolver, () => Now).ReadWithProvenance().Items);

        Assert.Equal((Recorder, (int?)10), (usage.App, usage.ProcessId));
    }

    [Theory]
    [InlineData(null, 100L)] // its start could not be read when it was seen
    [InlineData(100L, null)] // its start cannot be read now
    public void AProcessWhoseIdentityCannotBeConfirmedIsNotNamed(long? seen, long? now)
    {
        var camera = new FakeSource(DeviceKind.Webcam, CapabilityStore.CameraSensor,
            new LiveCaptureSession(10, Capturing: true) { Start = new ProcessStartBinding(seen) });
        var resolver = new FakeResolver { [10] = new(Recorder, null) { StartTicks = now } };

        var usage = Assert.Single(new LiveCaptureReader([camera], resolver, () => Now).ReadWithProvenance().Items);

        Assert.Equal(LiveCaptureReader.UnidentifiedApp(10), usage.App);
        Assert.True(usage.Active);
    }

    [Fact]
    public void SeveralProcessesOfOneAppAreOneUsageWithoutASinglePid()
    {
        var mic = new FakeSource(DeviceKind.Microphone, CapabilityStore.AudioSession,
            new LiveCaptureSession(10, Capturing: true), new LiveCaptureSession(11, Capturing: true));
        var resolver = new FakeResolver { [10] = new(Recorder, null), [11] = new(Recorder.ToUpperInvariant(), null) };

        var usage = Assert.Single(new LiveCaptureReader([mic], resolver, () => Now).ReadWithProvenance().Items);

        Assert.Null(usage.ProcessId);
    }

    [Fact]
    public void TheStartIsWhenTheUseWasFirstSeenAndIsKeptWhileItLasts()
    {
        var clock = Now;
        var mic = new FakeSource(DeviceKind.Microphone, CapabilityStore.AudioSession, new LiveCaptureSession(42, Capturing: true));
        var resolver = new FakeResolver { [42] = new(Recorder, null) };
        var reader = new LiveCaptureReader([mic], resolver, () => clock);

        reader.ReadWithProvenance();
        clock = Now.AddMinutes(3);
        var stillCapturing = Assert.Single(reader.ReadWithProvenance().Items);
        Assert.Equal(Now, stillCapturing.LastStart);

        mic.Sessions = [];
        Assert.Empty(reader.ReadWithProvenance().Items);
        mic.Sessions = [new LiveCaptureSession(42, Capturing: true)];
        clock = Now.AddMinutes(5);
        Assert.Equal(Now.AddMinutes(5), Assert.Single(reader.ReadWithProvenance().Items).LastStart);
    }

    [Fact]
    public void AStartIsKeptAcrossAReadTheSourceCouldNotMake()
    {
        var clock = Now;
        var mic = new FakeSource(DeviceKind.Microphone, CapabilityStore.AudioSession, new LiveCaptureSession(42, Capturing: true));
        var resolver = new FakeResolver { [42] = new(Recorder, null) };
        var reader = new LiveCaptureReader([mic], resolver, () => clock);

        reader.ReadWithProvenance();
        mic.Failing = true;
        reader.ReadWithProvenance();
        mic.Failing = false;
        clock = Now.AddMinutes(1);

        Assert.Equal(Now, Assert.Single(reader.ReadWithProvenance().Items).LastStart);
    }

    // ---- CompositeCapabilityAccessReader --------------------------------------------------------

    [Fact]
    public void TheCompositeJoinsItemsAndGapsOfEveryReader()
    {
        var registry = new SnapshotReader(new CapabilityAccessSnapshot(
            [Usage(DeviceKind.Webcam, "old-app", CapabilityStore.CurrentUser, active: false)],
            [new CapabilityGap(DeviceKind.Webcam, CapabilityStore.LocalMachine)]));
        var live = new SnapshotReader(new CapabilityAccessSnapshot(
            [Usage(DeviceKind.Microphone, Recorder, CapabilityStore.AudioSession, active: true)], []));

        var read = new CompositeCapabilityAccessReader(registry, live).ReadWithProvenance();

        Assert.Equal(2, read.Items.Count);
        Assert.Single(read.Gaps);
        Assert.True(read.ProvenanceKnown);
    }

    [Fact]
    public void ACompositeWithACountOnlyReaderLosesProvenanceButKeepsTheCounts()
    {
        var countOnly = new CountOnlyReader(new AcquisitionSnapshot<DeviceUsage>([], unreadableSources: 1));
        var live = new SnapshotReader(new CapabilityAccessSnapshot([], []));

        var read = new CompositeCapabilityAccessReader(countOnly, live).ReadWithProvenance();

        Assert.False(read.ProvenanceKnown);
        Assert.Equal(1, read.UnattributedSources);
        Assert.False(read.IsComplete);
    }

    [Fact]
    public void AReaderThatThrowsAnAcquisitionFailureIsAnUnattributedGapNotALostWorker()
    {
        var live = new SnapshotReader(new CapabilityAccessSnapshot(
            [Usage(DeviceKind.Microphone, Recorder, CapabilityStore.AudioSession, active: true)], []));

        var read = new CompositeCapabilityAccessReader(new ThrowingReader(), live).ReadWithProvenance();

        Assert.Single(read.Items);
        Assert.False(read.IsComplete);
        Assert.False(read.ProvenanceKnown);
    }

    // ---- The monitor over consent store + live sources -------------------------------------------

    [Fact]
    public void ALiveUseIsAnnouncedOnceEvenWhenTheConsentStoreRecordsItAStartLater()
    {
        // On a build that still writes the consent store both sources see the same use. The consent
        // store's start can be later than the moment the live source first saw it; the app must not
        // be announced twice.
        var live = Usage(DeviceKind.Microphone, Recorder, CapabilityStore.AudioSession, active: true) with { LastStart = Now };
        var registry = Usage(DeviceKind.Microphone, Recorder, CapabilityStore.CurrentUser, active: true) with { LastStart = Now.AddSeconds(2) };

        var events = WatchProvenance(
            new CapabilityAccessSnapshot([], []),
            new CapabilityAccessSnapshot([live], []),
            new CapabilityAccessSnapshot([live, registry], []),
            new CapabilityAccessSnapshot([], []));

        Assert.Equal([AvEventKind.Activated, AvEventKind.Deactivated], events.Select(e => e.Kind));
        Assert.DoesNotContain(events, e => e.AlreadyInUse);
    }

    [Fact]
    public void ARestartInTheSameSourceIsStillAnnounced()
    {
        var first = Usage(DeviceKind.Microphone, Recorder, CapabilityStore.AudioSession, active: true) with { LastStart = Now };
        var again = first with { LastStart = Now.AddMinutes(1) };

        var events = WatchProvenance(
            new CapabilityAccessSnapshot([], []),
            new CapabilityAccessSnapshot([first], []),
            new CapabilityAccessSnapshot([again], []));

        Assert.Equal([AvEventKind.Activated, AvEventKind.Activated], events.Select(e => e.Kind));
    }

    [Fact]
    public void AFailedLiveReadDoesNotAnnounceAStop()
    {
        var live = Usage(DeviceKind.Microphone, Recorder, CapabilityStore.AudioSession, active: true);

        var events = WatchProvenance(
            new CapabilityAccessSnapshot([], []),
            new CapabilityAccessSnapshot([live], []),
            new CapabilityAccessSnapshot([], [new CapabilityGap(DeviceKind.Microphone, CapabilityStore.AudioSession)]),
            new CapabilityAccessSnapshot([live], []));

        Assert.Equal(AvEventKind.Activated, Assert.Single(events).Kind);
    }

    [Theory]
    [InlineData(DeviceKind.Webcam, CapabilityStore.CameraSensor)]
    [InlineData(DeviceKind.Microphone, CapabilityStore.AudioSession)]
    public void AUseAlreadyInProgressWhenTheWatchStartsIsAnnouncedOnce(DeviceKind kind, CapabilityStore store)
    {
        var live = Usage(kind, Recorder, store, active: true);
        var registry = Usage(kind, Recorder, CapabilityStore.CurrentUser, active: true);

        var events = WatchProvenance(
            new CapabilityAccessSnapshot([live, registry], []),
            new CapabilityAccessSnapshot([live, registry], []),
            new CapabilityAccessSnapshot([], []));

        Assert.Equal([AvEventKind.Activated, AvEventKind.Deactivated], events.Select(e => e.Kind));
        Assert.Equal(store, events[0].Usage.Store);
        Assert.True(events[0].AlreadyInUse); // WinSight did not see it begin, and must not say it did
    }

    [Fact]
    public void AConsentStoreRecordWithoutAStopIsNotAnnouncedWhenTheWatchStarts()
    {
        // The consent store keeps a record open for an app that ended without reporting a stop, for months
        // sometimes: it is not evidence that the device is in use now.
        var leftover = Usage(DeviceKind.Microphone, Recorder, CapabilityStore.CurrentUser, active: true);

        Assert.Empty(WatchProvenance(
            new CapabilityAccessSnapshot([leftover], []),
            new CapabilityAccessSnapshot([leftover], [])));
    }

    // ---- ConsentStoreFreshness ---------------------------------------------------------------

    [Fact]
    public void ALiveUseTheConsentStoreNeverRecordedIsUnrecorded()
    {
        var boot = Now.AddHours(-1);
        var live = Usage(DeviceKind.Microphone, Recorder, CapabilityStore.AudioSession, active: true);
        var stale = Usage(DeviceKind.Microphone, Recorder, CapabilityStore.CurrentUser, active: false);
        stale = stale with { LastStart = Now.AddDays(-60), LastStop = Now.AddDays(-60) };

        Assert.Equal([live], ConsentStoreFreshness.Unrecorded([live, stale], boot));
    }

    [Fact]
    public void ALiveUseTheConsentStoreRecordedSinceBootIsNotUnrecorded()
    {
        var boot = Now.AddHours(-1);
        var live = Usage(DeviceKind.Microphone, Recorder, CapabilityStore.AudioSession, active: true);
        var recorded = Usage(DeviceKind.Microphone, Recorder.ToUpperInvariant(), CapabilityStore.LocalMachine, active: true);
        recorded = recorded with { LastStart = Now.AddMinutes(-2) };

        Assert.Empty(ConsentStoreFreshness.Unrecorded([live, recorded], boot));
    }

    [Fact]
    public void ConsentStoreRecordsAreNeverThemselvesUnrecorded()
    {
        var registryOnly = Usage(DeviceKind.Webcam, "app", CapabilityStore.CurrentUser, active: true);

        Assert.Empty(ConsentStoreFreshness.Unrecorded([registryOnly], Now.AddHours(-1)));
    }

    // ---- CompositeChangeSignal ---------------------------------------------------------------

    [Fact]
    public void TheCompositeSignalWakesOnAnyPart()
    {
        using var a = new TestSignal(observing: true);
        using var b = new TestSignal(observing: true);
        using var composite = new CompositeChangeSignal(a, b);

        var wake = composite.Start();
        Assert.NotNull(wake);
        Assert.False(wake.WaitOne(0));

        b.Trigger();
        Assert.True(wake.WaitOne(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void TheCompositeSignalObservesOnlyWhileEveryPartDoes()
    {
        using var a = new TestSignal(observing: true);
        using var b = new TestSignal(observing: false);
        using var composite = new CompositeChangeSignal(a, b);
        composite.Start();

        Assert.False(composite.IsObserving);
        b.Observing = true;
        Assert.True(composite.IsObserving);
    }

    [Fact]
    public void APartThatCannotStartLeavesTheOthersWakingButIsNotObserving()
    {
        using var a = new TestSignal(observing: true);
        using var dead = new TestSignal(observing: true) { StartsNothing = true };
        using var composite = new CompositeChangeSignal(a, dead);

        var wake = composite.Start();
        Assert.NotNull(wake);
        Assert.False(composite.IsObserving);
        a.Trigger();
        Assert.True(wake.WaitOne(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void DisposingTheCompositeDisposesEveryPart()
    {
        var a = new TestSignal(observing: true);
        var b = new TestSignal(observing: true);
        var composite = new CompositeChangeSignal(a, b);
        composite.Start();

        composite.Dispose();

        Assert.True(a.Disposed && b.Disposed);
        Assert.False(composite.IsObserving);
    }

    // ---- helpers -------------------------------------------------------------------------------

    private static DeviceUsage Usage(DeviceKind kind, string app, CapabilityStore store, bool active) =>
        new(kind, app, Packaged: false, Now, active ? null : Now, active) { Store = store };

    private static List<DeviceEvent> WatchProvenance(params CapabilityAccessSnapshot[] reads)
    {
        using var stop = new CancellationTokenSource();
        var reader = new ScriptReader(reads, stop);
        var events = new List<DeviceEvent>();
        new CameraMicMonitor(reader, TimeSpan.Zero).Watch(events.Add, stop.Token);
        return events;
    }

    private sealed class ScriptReader(CapabilityAccessSnapshot[] reads, CancellationTokenSource stop) : ICapabilityAccessReader
    {
        private int _next;
        public AcquisitionSnapshot<DeviceUsage> ReadWithCoverage() => ReadWithProvenance().ToCoverage();
        public CapabilityAccessSnapshot ReadWithProvenance()
        {
            var read = reads[_next++];
            if (_next == reads.Length)
            {
                stop.Cancel();
            }
            return read;
        }
    }

    private sealed class FakeSource(DeviceKind kind, CapabilityStore store, params LiveCaptureSession[] sessions) : ILiveCaptureSource
    {
        public IReadOnlyList<LiveCaptureSession> Sessions { get; set; } = sessions;
        public bool Failing { get; set; }
        public DeviceKind Kind => kind;
        public CapabilityStore Store => store;
        public LiveCaptureRead Read() => Failing ? LiveCaptureRead.Unavailable : new LiveCaptureRead(Sessions);
    }

    private sealed class FakeResolver : Dictionary<int, CaptureProcessIdentity>, ICaptureProcessResolver
    {
        public CaptureProcessIdentity? Resolve(int processId) => TryGetValue(processId, out var identity) ? identity : null;
    }

    private sealed class SnapshotReader(CapabilityAccessSnapshot snapshot) : ICapabilityAccessReader
    {
        public AcquisitionSnapshot<DeviceUsage> ReadWithCoverage() => snapshot.ToCoverage();
        public CapabilityAccessSnapshot ReadWithProvenance() => snapshot;
    }

    private sealed class CountOnlyReader(AcquisitionSnapshot<DeviceUsage> coverage) : ICapabilityAccessReader
    {
        public AcquisitionSnapshot<DeviceUsage> ReadWithCoverage() => coverage;
    }

    private sealed class ThrowingReader : ICapabilityAccessReader
    {
        public AcquisitionSnapshot<DeviceUsage> ReadWithCoverage() => throw new UnauthorizedAccessException("denied");
        public CapabilityAccessSnapshot ReadWithProvenance() => throw new UnauthorizedAccessException("denied");
    }

    private sealed class TestSignal(bool observing) : IChangeSignal
    {
        private readonly AutoResetEvent _event = new(false);
        private volatile bool _observing = observing;
        public bool Observing { get => _observing; set => _observing = value; }
        public bool StartsNothing { get; init; }
        public bool Disposed { get; private set; }
        public bool IsObserving => _observing;
        public WaitHandle? Start() => StartsNothing ? null : _event;
        public void Trigger() => _event.Set();
        public void Dispose() { Disposed = true; _event.Dispose(); }
    }
}

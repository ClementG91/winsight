using WinSight.AvMonitor;
using WinSight.Core;
using WinSight.Reporting;
using WinSight.Response;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// The application side of the live camera/microphone sources: naming the process a live source saw,
/// and saying in the report when the Windows consent store no longer records what is happening.
/// </summary>
public sealed class CameraMicLiveSourceTests
{
    private const string Recorder = @"C:\Tools\recorder.exe";
    private const string StoreApp = "Contoso.Recorder_8wekyb3d8bbwe";
    private static readonly DateTime Boot = new(2026, 12, 10, 7, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime Now = Boot.AddHours(2);

    // ---- CaptureDeviceProcessLocator ----------------------------------------------------------

    [Fact]
    public void AKnownPidIsResolvedDirectlyWithoutListingEveryProcess()
    {
        var inspector = new Inspector { [42] = new ProcessIdentity(42, 1, Recorder, null) };
        var locator = new CaptureDeviceProcessLocator(new NoListing(), inspector, _ => null);

        var match = locator.Locate(Live(Recorder, packaged: false, pid: 42));

        Assert.Equal(DeviceProcessResolution.Resolved, match.Resolution);
        Assert.Equal(42, Assert.Single(match.Processes).Identity.Pid);
    }

    [Fact]
    public void APidRecycledToAnotherProgramIsNotTakenForTheDeviceUser()
    {
        // Between the live read and the lookup the pid went to another image: fall back to the search.
        var inspector = new Inspector
        {
            [42] = new ProcessIdentity(42, 1, @"C:\Windows\notepad.exe", null),
            [77] = new ProcessIdentity(77, 2, Recorder, null),
        };
        var listing = new Listing(new RunningImage(42, @"C:\Windows\notepad.exe"), new RunningImage(77, Recorder));
        var locator = new CaptureDeviceProcessLocator(listing, inspector, _ => null);

        var match = locator.Locate(Live(Recorder, packaged: false, pid: 42));

        Assert.Equal(77, Assert.Single(match.Processes).Identity.Pid);
    }

    [Fact]
    public void AKnownPidOfAPackagedAppMustCarryThatPackage()
    {
        var inspector = new Inspector { [7] = new ProcessIdentity(7, 1, @"C:\Program Files\WindowsApps\Contoso\rec.exe", null) };
        var withPackage = new CaptureDeviceProcessLocator(new NoListing(), inspector, pid => pid == 7 ? StoreApp : null);

        var match = withPackage.Locate(Live(StoreApp, packaged: true, pid: 7));

        Assert.Equal(DeviceProcessResolution.Resolved, match.Resolution);

        var otherPackage = new CaptureDeviceProcessLocator(new Listing(), inspector, _ => "Fabrikam.Other_1234567890abc");
        Assert.Equal(DeviceProcessResolution.NotRunning, otherPackage.Locate(Live(StoreApp, packaged: true, pid: 7)).Resolution);
    }

    // ---- the av report -----------------------------------------------------------------------

    [Fact]
    public void ALiveUseCarriesItsSourceAndPid()
    {
        var report = Report(Live(Recorder, packaged: false, pid: 42));

        var item = Assert.Single(report.Items, i => i.Fields.ContainsKey("source") && i.Fields["source"] == "audioSession");
        Assert.Equal("42", item.Fields["pid"]);
        Assert.Equal(Severity.Notable, item.Severity);
        Assert.Contains("in use now", item.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void ALiveUseTheConsentStoreNeverRecordedSaysTheStoreIsNotKept()
    {
        var stale = new DeviceUsage(DeviceKind.Microphone, Recorder, false, Boot.AddDays(-58), Boot.AddDays(-58), false)
        {
            Store = CapabilityStore.CurrentUser,
        };

        var report = Report(Live(Recorder, packaged: false, pid: 42), stale);

        var finding = Assert.Single(report.Items, i => i.Fields.TryGetValue("kind", out var kind) && kind == "consentStoreNotKept");
        Assert.Equal(Severity.Unverified, finding.Severity);
        Assert.Contains("consent store", finding.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("1", finding.Fields["unrecordedLiveUses"]);
    }

    [Fact]
    public void ALiveUseTheConsentStoreAlsoRecordedRaisesNoStaleStoreFinding()
    {
        var recorded = new DeviceUsage(DeviceKind.Microphone, Recorder, false, Now.AddMinutes(-1), null, true)
        {
            Store = CapabilityStore.CurrentUser,
        };

        var report = Report(Live(Recorder, packaged: false, pid: 42), recorded);

        Assert.DoesNotContain(report.Items, i => i.Fields.TryGetValue("kind", out var kind) && kind == "consentStoreNotKept");
    }

    [Fact]
    public void AConsentStoreRecordIsLabelledAsSuch()
    {
        var recorded = new DeviceUsage(DeviceKind.Webcam, Recorder, false, Now.AddDays(-3), Now.AddDays(-3), false)
        {
            Store = CapabilityStore.LocalMachine,
        };

        var item = Assert.Single(Report(recorded).Items);

        Assert.Equal("consentStore", item.Fields["source"]);
        Assert.Null(item.Fields["pid"]);
    }

    // ---- helpers -------------------------------------------------------------------------------

    private static DeviceUsage Live(string app, bool packaged, int pid) =>
        new(DeviceKind.Microphone, app, packaged, Now, null, true) { Store = CapabilityStore.AudioSession, ProcessId = pid };

    private static ToolReport Report(params DeviceUsage[] usages) =>
        Adapters.CameraMic(
            new AcquisitionSnapshot<DeviceUsage>(usages, 0, 0),
            new PackageNameResolver(new PackageNameResolverTests.FakeNames(_ => null)),
            flaggedOnly: false,
            Boot);

    private sealed class Inspector : Dictionary<int, ProcessIdentity>, IProcessInspector
    {
        public ProcessIdentity? Capture(int pid, bool hashImage = false) => TryGetValue(pid, out var identity) ? identity : null;
    }

    private sealed class NoListing : IRunningImageSource
    {
        public IReadOnlyList<RunningImage> All() => throw new InvalidOperationException("a known pid must not list every process");
    }

    private sealed class Listing(params RunningImage[] images) : IRunningImageSource
    {
        public IReadOnlyList<RunningImage> All() => images;
    }
}

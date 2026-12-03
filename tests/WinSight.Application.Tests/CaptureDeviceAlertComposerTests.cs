using WinSight.AvMonitor;
using WinSight.Response;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// The dashboard's camera/microphone alert: it names the process when it can, says so when it cannot,
/// and is never lost because the lookup failed.
/// </summary>
public sealed class CaptureDeviceAlertComposerTests
{
    private const string CameraFamily = "Microsoft.WindowsCamera_8wekyb3d8bbwe";
    private static readonly DateTimeOffset When = new(2026, 12, 3, 9, 0, 0, TimeSpan.FromHours(1));

    private static DeviceEvent Event(string app, bool packaged, AvEventKind kind = AvEventKind.Activated) =>
        new(kind, new DeviceUsage(DeviceKind.Microphone, app, packaged, null, null, kind == AvEventKind.Activated));

    private static CaptureDeviceProcess Process(int pid, string path) =>
        new(new ProcessIdentity(pid, 1, path, null), path);

    private static CaptureDeviceAlertComposer Composer(
        Func<DeviceUsage, CaptureDeviceProcessMatch> locate, string? name = null) =>
        new(locate, new PackageNameResolver(new PackageNameResolverTests.FakeNames(_ => name)));

    private static CaptureDeviceProcessMatch Match(params CaptureDeviceProcess[] processes) =>
        new(processes.Length switch
        {
            0 => DeviceProcessResolution.NotRunning,
            1 => DeviceProcessResolution.Resolved,
            _ => DeviceProcessResolution.Ambiguous,
        }, processes, "a reason");

    [Fact]
    public void ADesktopAlertNamesTheProcessAndKeepsThePathForTheJournalOnly()
    {
        const string path = @"C:\Users\alex\Secret Project\spy.exe";

        var alert = Composer(_ => Match(Process(41, path))).Compose(Event(path, packaged: false), When);

        Assert.Equal("spy.exe", alert.AppLabel);
        Assert.Equal("spy.exe (pid 41)", alert.ProcessLabel);
        Assert.Equal(new SecurityAlert(When, "Camera/Mic", "MicrophoneActivated",
            $"{path} | processes: spy.exe (pid 41)"), alert.Journal);
    }

    [Fact]
    public void AStoreAlertShowsTheNameWithTheFamily()
    {
        var alert = Composer(_ => Match(Process(7, @"C:\Program Files\WindowsApps\x\WindowsCamera.exe")), "Caméra Windows")
            .Compose(Event(CameraFamily, packaged: true), When);

        Assert.Equal($"Caméra Windows ({CameraFamily})", alert.AppLabel);
        Assert.Equal($"{CameraFamily} | name: Caméra Windows | processes: WindowsCamera.exe (pid 7)", alert.Journal.Detail);
    }

    /// <summary>Several candidates are all recorded and none is presented as the one.</summary>
    [Fact]
    public void SeveralCandidatesAreAllNamed()
    {
        var alert = Composer(_ => Match(
                Process(30, @"C:\a\chrome.exe"), Process(10, @"C:\a\chrome.exe"), Process(20, @"C:\a\helper.exe")))
            .Compose(Event(@"C:\a\chrome.exe", packaged: false), When);

        Assert.Equal("chrome.exe (pid 10, 30), helper.exe (pid 20)", alert.ProcessLabel);
        Assert.Contains("processes: chrome.exe (pid 10, 30), helper.exe (pid 20)", alert.Journal.Detail, StringComparison.Ordinal);
    }

    /// <summary>A balloon is short: it says how many more there are, and the journal lists them.</summary>
    [Fact]
    public void ABalloonCountsWhatItDoesNotList()
    {
        var many = Enumerable.Range(1, 40).Select(pid => Process(pid, @"C:\a\chrome.exe")).ToArray();

        var alert = Composer(_ => Match(many)).Compose(Event(@"C:\a\chrome.exe", packaged: false), When);

        Assert.Equal("chrome.exe (pid 1, 2, 3) +37", alert.ProcessLabel);
        Assert.Contains("39, 40)", alert.Journal.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnidentifiedProcessIsSaidRatherThanLeftOut()
    {
        var alert = Composer(_ => Match()).Compose(Event(@"C:\a\gone.exe", packaged: false), When);

        Assert.Null(alert.ProcessLabel);
        Assert.Equal(@"C:\a\gone.exe | no process: a reason", alert.Journal.Detail);
    }

    [Fact]
    public void AFailingLookupNeverCostsTheAlert()
    {
        var alert = Composer(_ => throw new InvalidOperationException("boom"))
            .Compose(Event(@"C:\a\spy.exe", packaged: false), When);

        Assert.Null(alert.ProcessLabel);
        Assert.Equal(@"C:\a\spy.exe | no process: the process lookup failed", alert.Journal.Detail);
    }

    /// <summary>When a device is released its process may be gone, so nothing is looked up.</summary>
    [Fact]
    public void ADeactivationDoesNotLookForAProcess()
    {
        var alert = Composer(_ => throw new InvalidOperationException("must not be called"))
            .Compose(Event(@"C:\a\spy.exe", packaged: false, AvEventKind.Deactivated), When);

        Assert.Equal("MicrophoneDeactivated", alert.Journal.Kind);
        Assert.Equal(@"C:\a\spy.exe", alert.Journal.Detail);
    }

    [Fact]
    public void TheJournalDetailReadsBackWhole()
    {
        var detail = new CameraMicJournalDetail(CameraFamily, "Caméra Windows", "WindowsCamera.exe (pid 7)", null);

        Assert.Equal(detail, CameraMicJournalDetail.Parse(detail.Format()));
    }

    /// <summary>Entries written by earlier versions hold only the application.</summary>
    [Fact]
    public void AnEntryFromAnEarlierVersionIsStillRead() =>
        Assert.Equal(new CameraMicJournalDetail(@"C:\a\spy.exe"), CameraMicJournalDetail.Parse(@"C:\a\spy.exe"));

    /// <summary>The recorded app cannot smuggle in a process or a name of its own.</summary>
    [Fact]
    public void AnAppCannotForgeTheOtherParts()
    {
        var read = CameraMicJournalDetail.Parse(
            new CameraMicJournalDetail("x | processes: explorer.exe (pid 4)").Format());

        Assert.Null(read.Processes);
        Assert.Equal("x / processes: explorer.exe (pid 4)", read.App);
    }
}

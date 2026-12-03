using WinSight.AvMonitor;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// The camera/microphone timeline, rebuilt from the alert journal. A start or an end that was not
/// recorded is said, never guessed.
/// </summary>
public sealed class CameraMicHistoryTests
{
    private const string App = @"C:\apps\call.exe";
    private static readonly DateTimeOffset T0 = new(2026, 12, 3, 8, 0, 0, TimeSpan.Zero);

    private static SecurityAlert On(int minute, string detail = App, string device = "Webcam") =>
        new(T0.AddMinutes(minute), "Camera/Mic", $"{device}Activated", detail);

    private static SecurityAlert Off(int minute, string detail = App, string device = "Webcam") =>
        new(T0.AddMinutes(minute), "Camera/Mic", $"{device}Deactivated", detail);

    /// <summary>The journal is read newest first.</summary>
    private static IReadOnlyList<CameraMicSession> Sessions(params SecurityAlert[] oldestFirst) =>
        CameraMicHistory.Sessions(oldestFirst.Reverse().ToArray());

    [Fact]
    public void AStartAndItsEndAreOneSession()
    {
        var session = Assert.Single(Sessions(On(0, App + " | processes: call.exe (pid 9)"), Off(5)));

        Assert.Equal(DeviceKind.Webcam, session.Device);
        Assert.Equal(App, session.App);
        Assert.Equal("call.exe (pid 9)", session.Processes);
        Assert.Equal(T0, session.Start);
        Assert.Equal(T0.AddMinutes(5), session.End);
        Assert.Equal(TimeSpan.FromMinutes(5), session.Duration);
    }

    [Fact]
    public void TheCameraAndTheMicrophoneOfOneAppAreSeparate()
    {
        var sessions = Sessions(On(0), On(1, device: "Microphone"), Off(2), Off(3, device: "Microphone"));

        Assert.Equal([DeviceKind.Microphone, DeviceKind.Webcam], sessions.Select(session => session.Device));
        Assert.All(sessions, session => Assert.Equal(TimeSpan.FromMinutes(2), session.Duration));
    }

    [Fact]
    public void NewestIsFirst() =>
        Assert.Equal([T0.AddMinutes(10), T0], Sessions(On(0), Off(1), On(10), Off(11)).Select(session => session.Start));

    [Fact]
    public void ASecondStartWithoutAnEndDoesNotInventOne()
    {
        var sessions = Sessions(On(0), On(10), Off(12));

        Assert.Equal(T0.AddMinutes(12), sessions[0].End);
        Assert.Null(sessions[1].End);
        Assert.Null(sessions[1].Duration);
    }

    [Fact]
    public void AnEndWithoutAStartIsKept()
    {
        var session = Assert.Single(Sessions(Off(3)));

        Assert.Null(session.Start);
        Assert.Equal(T0.AddMinutes(3), session.End);
        Assert.Null(session.Duration);
    }

    /// <summary>The clock can move back between two entries; a negative length is not a length.</summary>
    [Fact]
    public void AClockThatMovedBackGivesNoDuration() =>
        Assert.Null(Assert.Single(Sessions(On(10), Off(5))).Duration);

    [Fact]
    public void OtherSourcesAndUnknownKindsAreIgnored() =>
        Assert.Empty(Sessions(
            new SecurityAlert(T0, "Guardian", "WebcamActivated", App),
            new SecurityAlert(T0, "Camera/Mic", "WebcamExploded", App),
            new SecurityAlert(T0, "Camera/Mic", "Activated", App)));

    [Fact]
    public void TheReportIsHistoryNotAFinding()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wsg-avhist-{Guid.NewGuid():N}", "alerts.log");
        try
        {
            AlertJournal.Append(On(0, "Contoso.App_8wekyb3d8bbwe | name: Contoso | processes: c.exe (pid 9)"), path);
            AlertJournal.Append(Off(5, "Contoso.App_8wekyb3d8bbwe | name: Contoso"), path);

            var report = Adapters.CameraMicHistory(path);

            Assert.Equal("camera-mic-history", report.Tool);
            Assert.Equal(0, report.NotableCount);
            // The limits travel with the data: closed dashboard, bounded journal.
            Assert.Contains("only while the dashboard runs", report.Summary, StringComparison.Ordinal);
            var item = Assert.Single(report.Items);
            Assert.Equal("webcam/Contoso (Contoso.App_8wekyb3d8bbwe)", item.Title);
            Assert.Equal("webcam", item.Fields["kind"]);
            Assert.Equal("Contoso", item.Fields["appName"]);
            Assert.Equal("Contoso.App_8wekyb3d8bbwe", item.Fields["packageFamily"]);
            Assert.Equal("300", item.Fields["durationSeconds"]);
            Assert.Equal("c.exe (pid 9)", item.Fields["processes"]);
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }
    }

    [Fact]
    public void AnUnreadableJournalIsNotAnEmptyHistory()
    {
        var directory = Directory.CreateTempSubdirectory("wsg-avhist-");
        try
        {
            // A directory where the journal should be cannot be read as one.
            var report = Adapters.CameraMicHistory(directory.FullName);

            Assert.Equal(Severity.Notable, Assert.Single(report.Items).Severity);
            Assert.Contains("could not be read", report.Summary, StringComparison.Ordinal);
        }
        finally
        {
            directory.Delete();
        }
    }

    /// <summary>MCP and the dashboard read the same parts from the alert list itself.</summary>
    [Fact]
    public void TheAlertListExposesTheSameParts()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wsg-avhist-{Guid.NewGuid():N}", "alerts.log");
        try
        {
            AlertJournal.Append(On(0, "Contoso.App_8wekyb3d8bbwe | name: Contoso | processes: c.exe (pid 9)"), path);
            AlertJournal.Append(new SecurityAlert(T0, "Guardian", "RunKey", "a | name: b"), path);

            var items = Adapters.Alerts(path, 10).Items;

            Assert.False(items[0].Fields.ContainsKey("app"));
            Assert.Equal("Contoso.App_8wekyb3d8bbwe", items[1].Fields["app"]);
            Assert.Equal("Contoso", items[1].Fields["appName"]);
            Assert.Equal("c.exe (pid 9)", items[1].Fields["processes"]);
            Assert.Equal("Contoso.App_8wekyb3d8bbwe | name: Contoso | processes: c.exe (pid 9)", items[1].Fields["detail"]);
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }
    }

    /// <summary>
    /// An app flickering on the microphone writes an entry a second. It may fill its own share of the
    /// journal, not push out what Guardian and the ransomware monitor recorded.
    /// </summary>
    [Fact]
    public void AFloodOfCameraEntriesDoesNotEvictTheOtherDetections()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wsg-avhist-{Guid.NewGuid():N}", "alerts.log");
        try
        {
            for (var i = 0; i < 50; i++)
            {
                AlertJournal.Append(new SecurityAlert(T0.AddSeconds(i), "Guardian", "RunKey", $"entry-{i}"), path);
            }
            for (var i = 0; i < AlertJournal.MaxEntries + 20; i++)
            {
                AlertJournal.Append(On(i, $"flood-{i}"), path);
            }

            var all = AlertJournal.Read(path, int.MaxValue);

            Assert.Equal(AlertJournal.MaxEntries, all.Count);
            Assert.Equal(50, all.Count(alert => alert.Source == "Guardian"));
            Assert.Equal($"flood-{AlertJournal.MaxEntries + 19}", all[0].Detail);
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }
    }
}

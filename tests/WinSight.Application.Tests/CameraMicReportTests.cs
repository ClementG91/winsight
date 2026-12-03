using WinSight.AvMonitor;
using WinSight.Core;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>The <c>av</c> report: readable Store names added beside fields that did not change.</summary>
public sealed class CameraMicReportTests
{
    private const string CameraFamily = "Microsoft.WindowsCamera_8wekyb3d8bbwe";
    private static readonly DateTime Start = new(2026, 12, 3, 8, 0, 0, DateTimeKind.Utc);

    private static readonly DateTime Boot = Start.AddHours(-1);

    private static ToolReport Report(DeviceUsage usage, string? name) =>
        Adapters.CameraMic(
            new AcquisitionSnapshot<DeviceUsage>([usage], 0, 0),
            new PackageNameResolver(new PackageNameResolverTests.FakeNames(_ => name)),
            flaggedOnly: false,
            Boot);

    private static DeviceUsage StillOpen(DateTime start) =>
        new(DeviceKind.Microphone, @"C:\apps\call.exe", Packaged: false, start, null, Active: true);

    /// <summary>
    /// Seen on a real PC: an app killed mid-call leaves a start without a stop, and the report said
    /// "in use now" six months later. No use survives a restart of Windows. It stays listed, because a
    /// wrong clock could produce the same dates, but it is no longer an alert.
    /// </summary>
    [Fact]
    public void AUseLeftOpenBeforeWindowsStartedIsNotReportedAsLive()
    {
        var report = Report(StillOpen(Boot.AddMonths(-6)), null);

        var item = Assert.Single(report.Items);
        Assert.Equal(Severity.Unverified, item.Severity);
        Assert.DoesNotContain("in use now", item.Detail, StringComparison.Ordinal);
        Assert.Equal("True", item.Fields["startedBeforeBoot"]);
        Assert.Equal("True", item.Fields["active"]);
        Assert.Contains("0 live now", report.Summary, StringComparison.Ordinal);
        Assert.Contains("1 without a recorded stop", report.Summary, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(0)]
    [InlineData(-1)]
    public void AUseStartedAroundOrAfterBootIsLive(int minutesAfterBoot)
    {
        var report = Report(StillOpen(Boot.AddMinutes(minutesAfterBoot)), null);

        Assert.Equal(Severity.Notable, Assert.Single(report.Items).Severity);
        Assert.Contains("1 live now", report.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public void AStoreAppCarriesItsNameAndItsFamily()
    {
        var item = Assert.Single(Report(
            new(DeviceKind.Webcam, CameraFamily, Packaged: true, Start, null, Active: true), "Caméra Windows").Items);

        Assert.Equal($"webcam/Caméra Windows ({CameraFamily})", item.Title);
        Assert.Equal("Caméra Windows", item.Fields["appName"]);
        Assert.Equal(CameraFamily, item.Fields["packageFamily"]);
        // The fields scripts already read are what they were.
        Assert.Equal(CameraFamily, item.Fields["app"]);
        Assert.Equal("webcam", item.Fields["kind"]);
        Assert.Equal("True", item.Fields["packaged"]);
        Assert.Equal("True", item.Fields["active"]);
    }

    [Fact]
    public void WithoutANameTheFamilyStandsAlone()
    {
        var item = Assert.Single(Report(
            new(DeviceKind.Microphone, CameraFamily, Packaged: true, Start, Start, Active: false), null).Items);

        Assert.Equal($"mic/{CameraFamily}", item.Title);
        Assert.Null(item.Fields["appName"]);
        Assert.Equal(CameraFamily, item.Fields["packageFamily"]);
    }

    [Fact]
    public void ADesktopAppIsReportedAsBefore()
    {
        var item = Assert.Single(Report(
            new(DeviceKind.Microphone, @"C:\apps\spy.exe", Packaged: false, Start, null, Active: true), "never").Items);

        Assert.Equal(@"mic/C:\apps\spy.exe", item.Title);
        Assert.Null(item.Fields["appName"]);
        Assert.Null(item.Fields["packageFamily"]);
    }
}

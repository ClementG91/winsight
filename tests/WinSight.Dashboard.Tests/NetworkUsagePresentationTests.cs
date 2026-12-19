using WinSight.Application;
using WinSight.Core;
using WinSight.NetUsage;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>The traffic rows in the operator's language, which are also the chart's table.</summary>
[Collection(LocalizationCollection.Name)]
public sealed class NetworkUsagePresentationTests
{
    private static FindingPresentation Present(
        string culture, string tool, params (string Key, string? Value)[] fields)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            var item = new ReportItem(
                Severity.Info, "english title", "english detail", fields.ToDictionary(f => f.Key, f => f.Value));
            return DashboardFindingPresenter.Present(tool, item, localization);
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    [Theory]
    [InlineData("en", "received 3.0 GB, sent 1.5 KB")]
    [InlineData("fr", "reçu 3,0 Go, envoyé 1,5 Ko")]
    [InlineData("es", "recibido 3,0 GB, enviado 1,5 KB")]
    public void VolumesFollowTheLanguage(string culture, string volumes)
    {
        var row = Present(culture, "network-usage",
            ("kind", "executable"), ("app", @"C:\a\chrome.exe"), ("path", @"C:\a\chrome.exe"),
            ("receivedBytes", "3221225472"), ("sentBytes", "1536"));

        Assert.Equal("chrome.exe", row.Title);
        Assert.Equal($@"{volumes}, C:\a\chrome.exe", row.Detail);
    }

    [Fact]
    public void AnAxisHasNoUselessDecimal()
    {
        var original = LocalizationManager.Instance.CurrentCode;
        try
        {
            LocalizationManager.Instance.SetCulture("en");
            Assert.Equal("20 GB", DashboardFindingPresenter.RoundBytes(20UL << 30, LocalizationManager.Instance));
            Assert.Equal("512 MB", DashboardFindingPresenter.RoundBytes(512UL << 20, LocalizationManager.Instance));
        }
        finally
        {
            LocalizationManager.Instance.SetCulture(original);
        }
    }

    [Fact]
    public void AStoreAppKeepsItsFamilyBesideItsName()
    {
        var row = Present("fr", "network-usage",
            ("kind", "package"), ("app", "Claude_x"), ("appName", "Claude"), ("receivedBytes", "0"), ("sentBytes", "0"));

        Assert.Equal("Claude (Claude_x)", row.Title);
        Assert.Equal("reçu 0 o, envoyé 0 o", row.Detail);
    }

    [Theory]
    [InlineData("system", "System", "Noyau Windows (System)")]
    [InlineData("unattributed", "", "Trafic que Windows n’attribue à aucune application")]
    public void WhatHasNoApplicationIsNamedInTheLanguage(string kind, string app, string title) =>
        Assert.Equal(title, Present("fr", "network-usage",
            ("kind", kind), ("app", app), ("receivedBytes", "1"), ("sentBytes", "1")).Title);

    [Fact]
    public void ADayIsWrittenInFullAndAnHourWithItsTime()
    {
        var day = Present("fr", "network-usage-timeline",
            ("kind", "day"), ("start", "2026-12-03T00:00:00.0000000+01:00"), ("receivedBytes", "1"), ("sentBytes", "0"));
        var hour = Present("fr", "network-usage-timeline",
            ("kind", "hour"), ("start", "2026-12-03T14:00:00.0000000+01:00"), ("receivedBytes", "1"), ("sentBytes", "0"));

        Assert.Equal("jeudi 3 décembre 2026", day.Title);
        Assert.Equal("03/12/2026 14:00", hour.Title);
        Assert.Equal("reçu 1 o, envoyé 0 o", day.Detail);
    }

    [Theory]
    [InlineData("network-usage")]
    [InlineData("network-usage-timeline")]
    public void DataThatCouldNotBeReadIsSaid(string tool) =>
        Assert.DoesNotContain("english", Present("es", tool, ("kind", "acquisitionCoverage")).Detail, StringComparison.Ordinal);

    [Fact]
    public void ARowLeadsBackToItsApplication()
    {
        var app = new AppUsage(@"\device\harddiskvolume3\a.exe", UsageAppKind.Executable, @"C:\a.exe", new UsageAmount(1, 1));
        var unnamed = new AppUsage("", UsageAppKind.Unattributed, null, new UsageAmount(1, 1));
        var scan = new NetworkUsageScan(
            new NetworkUsageHistory(
                UsagePeriod.Create(1, DateTimeOffset.Now, TimeZoneInfo.Local),
                new AcquisitionSnapshot<AppUsage>([app, unnamed]),
                []),
            []);

        Assert.Same(app, scan.AppOf(Row(("app", @"C:\a.exe"))));
        Assert.Same(unnamed, scan.AppOf(Row(("app", ""))));
        Assert.Null(scan.AppOf(Row(("start", "2026-12-03"))));

        static ReportItem Row(params (string Key, string? Value)[] fields) =>
            new(Severity.Info, "t", "d", fields.ToDictionary(f => f.Key, f => f.Value));
    }

    /// <summary>The two reports are one result: showing or exporting one without the other would mislead.</summary>
    [Fact]
    public void BothReportsAreKeptTogetherAndForgottenTogether()
    {
        var cache = new DashboardReportCache();
        var apps = new ToolReport("network-usage", "apps", []);
        var days = new ToolReport("network-usage-timeline", "days", []);
        var tool = DashboardTools.ForCommand("usage")!;

        cache.Store([apps, days], flaggedOnly: true);

        Assert.Equal([apps, days], cache.Select(tool, flaggedOnly: true).Reports);
        cache.Remove(tool, flaggedOnly: true);
        Assert.False(cache.Select(tool, flaggedOnly: true).Available);
    }
}

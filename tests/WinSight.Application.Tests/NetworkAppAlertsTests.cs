using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>The journal entries for new network applications, and the report that reads them back.</summary>
public sealed class NetworkAppAlertsTests : IDisposable
{
    private static readonly DateTimeOffset At = new(2026, 12, 3, 14, 0, 0, TimeSpan.Zero);
    private readonly string _folder = Directory.CreateTempSubdirectory("winsight-netalerts-").FullName;

    private string Journal => Path.Combine(_folder, "alerts.log");

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private static NetworkApp App(string name, NetworkAppTrust trust, string? signer = null) =>
        new(name, name, name, trust, signer);

    [Theory]
    [InlineData(NetworkAppTrust.Signed, "NewSignedApp", Severity.Info)]
    [InlineData(NetworkAppTrust.Package, "NewStoreApp", Severity.Info)]
    [InlineData(NetworkAppTrust.Unverified, "NewUnverifiedApp", Severity.Unverified)]
    [InlineData(NetworkAppTrust.Unsigned, "NewUnsignedApp", Severity.Notable)]
    public void EachKindHasItsSeverity(NetworkAppTrust trust, string kind, Severity severity)
    {
        var alert = Assert.Single(NetworkAppAlerts.Compose(new([App(@"C:\a.exe", trust, "CN=Contoso")], null), At));
        Assert.Equal(("Network", kind, @"C:\a.exe  [CN=Contoso]"), (alert.Source, alert.Kind, alert.Detail));

        AlertJournal.Append(alert, Journal);
        var item = Assert.Single(Adapters.Alerts(Journal, 10).Items);
        Assert.Equal(severity, item.Severity);
        Assert.Contains(@"first network use: C:\a.exe  [CN=Contoso]", item.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void OneLookCannotFillTheJournal()
    {
        var apps = Enumerable.Range(0, 1000).Select(i => App($"{i}", NetworkAppTrust.Unsigned)).ToList();

        var alerts = NetworkAppAlerts.Compose(new(apps, null), At);

        Assert.Equal(NetworkAppAlerts.MaxListed + 1, alerts.Count);
        Assert.Equal((NetworkAppAlerts.NotListed, "980"), (alerts[^1].Kind, alerts[^1].Detail));
        Assert.Equal(20, NetworkAppAlerts.Compose(new(apps.Take(20).ToList(), null), At).Count);
    }

    [Fact]
    public void LearningIsSaidWithItsCount()
    {
        var alert = Assert.Single(NetworkAppAlerts.Compose(new([], 42), At));
        AlertJournal.Append(alert, Journal);

        var report = Adapters.Alerts(Journal, 10);

        Assert.Equal(Severity.Info, Assert.Single(report.Items).Severity);
        Assert.Contains("42 application(s)", report.Items[0].Detail, StringComparison.Ordinal);
        Assert.Equal("0 recorded detection(s), 1 other network notice(s), newest first", report.Summary);
    }

    [Fact]
    public void NewApplicationsNeverPushOutAnotherDetection()
    {
        AlertJournal.Append(new(At, "Guardian", "RunKey", "mine"), Journal);
        for (var i = 0; i < AlertJournal.MaxEntries + 20; i++)
        {
            AlertJournal.Append(new(At, NetworkAppAlerts.Source, NetworkAppAlerts.NewUnsigned, $"flood-{i}"), Journal);
        }

        var all = AlertJournal.Read(Journal, int.MaxValue);

        Assert.Equal(AlertJournal.MaxEntries, all.Count);
        Assert.Equal("mine", all[^1].Detail);
        Assert.Equal($"flood-{AlertJournal.MaxEntries + 19}", all[0].Detail);
        Assert.Equal("flood-21", all[^2].Detail);
    }
}

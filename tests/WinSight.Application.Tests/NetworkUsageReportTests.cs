using System.Globalization;

using WinSight.Core;
using WinSight.NetUsage;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// The <c>usage</c> reports: what each application moved, and when. A volume is a fact to consult, so
/// nothing here is a finding except data that could not be read.
/// </summary>
public sealed class NetworkUsageReportTests
{
    private const string Family = "Claude_pzs8sxrjxfjjc";
    private const string ChromeId = @"\device\harddiskvolume3\apps\chrome.exe";
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 14, 30, 0, TimeSpan.Zero);

    private static readonly Dictionary<string, string> Volumes = new(StringComparer.OrdinalIgnoreCase)
    {
        [@"\Device\HarddiskVolume3"] = "C:",
    };

    private static async Task<IReadOnlyList<ToolReport>> Reports(int days, params INetworkUsageConnection[] connections)
    {
        var history = await new NetworkUsageReader(new Source(connections), () => Volumes)
            .ReadAsync(UsagePeriod.Create(days, Now, TimeZoneInfo.Utc), CancellationToken.None);
        return NetworkUsageReports.Build(
            history,
            new Verifier(),
            new PackageNameResolver(new PackageNameResolverTests.FakeNames(_ => "Claude")),
            CancellationToken.None);
    }

    private static Connection Moved(params (string App, ulong Received, ulong Sent)[] apps) => new(apps);

    [Fact]
    public async Task AnExecutableShowsItsVolumesPathAndSignature()
    {
        var report = (await Reports(7, Moved((ChromeId, 3UL * 1024 * 1024 * 1024, 1024))))[0];

        Assert.Equal("network-usage", report.Tool);
        var item = Assert.Single(report.Items);
        Assert.Equal(Severity.Info, item.Severity);
        Assert.Equal("chrome.exe", item.Title);
        Assert.Contains("received 3.0 GB, sent 1.0 KB", item.Detail, StringComparison.Ordinal);
        Assert.Contains(@"C:\apps\chrome.exe", item.Detail, StringComparison.Ordinal);
        Assert.Equal("executable", item.Fields["kind"]);
        // Never the kernel path when the drive is known: MCP hides the user's folder in drive paths only.
        Assert.Equal(@"C:\apps\chrome.exe", item.Fields["app"]);
        Assert.DoesNotContain(item.Fields.Values, value => value?.Contains("harddiskvolume", StringComparison.OrdinalIgnoreCase) == true);
        Assert.Equal(@"C:\apps\chrome.exe", item.Fields["path"]);
        Assert.Equal("3221225472", item.Fields["receivedBytes"]);
        Assert.Equal("1024", item.Fields["sentBytes"]);
        Assert.Equal("SignedTrusted", item.Fields["signature"]);
        Assert.Equal("CN=Contoso", item.Fields["signer"]);
    }

    /// <summary>Same rule as the camera report: the name is the publisher's, the family is the proof.</summary>
    [Fact]
    public async Task AStoreAppShowsItsNameWithItsFamily()
    {
        var item = Assert.Single((await Reports(7, Moved((Family, 1, 1))))[0].Items);

        Assert.Equal($"Claude ({Family})", item.Title);
        Assert.Equal("package", item.Fields["kind"]);
        Assert.Equal("Claude", item.Fields["appName"]);
        Assert.Equal(Family, item.Fields["packageFamily"]);
        Assert.Null(item.Fields["signature"]);
    }

    [Theory]
    [InlineData("System", "system", "Windows kernel (System)")]
    [InlineData("", "unattributed", "not attributed to an application by Windows")]
    [InlineData("something new", "other", "something new")]
    [InlineData(@"\device\mup\server\share\tool.exe", "executable", "tool.exe")]
    public async Task TheRestIsNamedForWhatItIs(string id, string kind, string title)
    {
        var item = Assert.Single((await Reports(7, Moved((id, 1, 1))))[0].Items);

        Assert.Equal((kind, title), (item.Fields["kind"], item.Title));
        Assert.Null(item.Fields["signature"]);
        Assert.Null(item.Fields["path"]);
    }

    [Fact]
    public async Task EachDayIsALineOfItsOwn()
    {
        var report = (await Reports(7, Moved((ChromeId, 2048, 1024))))[1];

        Assert.Equal("network-usage-timeline", report.Tool);
        Assert.Equal(7, report.Items.Count);
        var today = report.Items[^1];
        Assert.Equal("2026-12-03", today.Title);
        Assert.Equal("received 2.0 KB, sent 1.0 KB", today.Detail);
        Assert.Equal("day", today.Fields["kind"]);
        Assert.Equal("2026-12-03T00:00:00.0000000+00:00", today.Fields["start"]);
        Assert.Equal("2048", today.Fields["receivedBytes"]);
        Assert.Equal(0, report.NotableCount);
    }

    [Fact]
    public async Task ASingleDayIsCutByTheHour()
    {
        var report = (await Reports(1, Moved((ChromeId, 2048, 1024))))[1];

        Assert.Equal(15, report.Items.Count);
        Assert.Equal("2026-12-03 14:00", report.Items[^1].Title);
        Assert.Equal("hour", report.Items[^1].Fields["kind"]);
    }

    [Fact]
    public async Task TheSummarySaysThePeriodAndTheTotals()
    {
        var summary = (await Reports(7, Moved((ChromeId, 2048, 1024), (Family, 1024, 0))))[0].Summary;

        Assert.Contains("2 application(s)", summary, StringComparison.Ordinal);
        Assert.Contains("since 2026-11-27", summary, StringComparison.Ordinal);
        Assert.Contains("received 3.0 KB, sent 1.0 KB", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("VPN", summary, StringComparison.Ordinal);
    }

    /// <summary>A VPN carries an application's bytes again under its own program's name.</summary>
    [Fact]
    public async Task SeveralConnectionsWarnAboutCountingTwice()
    {
        var reports = await Reports(7, Moved((ChromeId, 2048, 1024)), Moved(("System", 2048, 1024)));

        Assert.Contains("VPN", reports[0].Summary, StringComparison.Ordinal);
        Assert.Equal(0, reports[0].NotableCount);
    }

    [Fact]
    public async Task AnUnreadableConnectionIsAFindingInBothReports()
    {
        var reports = await Reports(7, new Connection([]) { Fails = true });

        Assert.All(reports, report =>
        {
            Assert.Contains("scan incomplete", report.Summary, StringComparison.Ordinal);
            Assert.Equal(1, report.NotableCount);
        });
    }

    [Fact]
    public async Task NoHistoryIsSaidRatherThanAnEmptyList() =>
        Assert.Contains("no network usage recorded", (await Reports(7))[0].Summary, StringComparison.Ordinal);

    [Theory]
    [InlineData(0UL, "0 B")]
    [InlineData(1023UL, "1023 B")]
    [InlineData(1024UL, "1.0 KB")]
    [InlineData(1536UL, "1.5 KB")]
    [InlineData(1048575UL, "1.0 MB")]
    [InlineData(109951162777600UL, "100.0 TB")]
    [InlineData(ulong.MaxValue, "16777216.0 TB")]
    public void BytesReadLikeWindowsShowsThem(ulong bytes, string text) =>
        Assert.Equal(text, ByteText.Format(bytes, CultureInfo.InvariantCulture, ByteText.EnglishUnits));

    [Theory]
    [InlineData(0)]
    [InlineData(61)]
    public void DaysOutsideTheHistoryAreRefused(int days) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => Adapters.NetworkUsage(days));

    /// <summary>The real acquisition of the machine running the tests.</summary>
    [Fact]
    public void TheRealHistoryMakesTwoReports()
    {
        var scan = Adapters.NetworkUsage(1);

        Assert.Equal(["network-usage", "network-usage-timeline"], scan.Reports.Select(report => report.Tool));
        Assert.NotEmpty(scan.Reports[1].Items);
    }

    private sealed class Source(IReadOnlyList<INetworkUsageConnection> connections) : INetworkUsageSource
    {
        public IReadOnlyList<INetworkUsageConnection> Connections() => connections;
    }

    /// <summary>Everything moved during the last hour of the window.</summary>
    private sealed class Connection(IReadOnlyList<(string App, ulong Received, ulong Sent)> apps) : INetworkUsageConnection
    {
        public bool Fails { get; init; }

        public Task<IReadOnlyList<AttributedUsage>> ReadAppsAsync(UsageBucket window, CancellationToken cancellationToken) =>
            Fails
                ? Task.FromException<IReadOnlyList<AttributedUsage>>(new InvalidOperationException("refused"))
                : Task.FromResult<IReadOnlyList<AttributedUsage>>(
                    apps.Select(app => new AttributedUsage(app.App, app.Received, app.Sent)).ToList());

        public Task<IReadOnlyList<UsageAmount>> ReadHoursAsync(UsageBucket window, CancellationToken cancellationToken)
        {
            var hours = new UsageAmount[(int)Math.Ceiling((window.End - window.Start).TotalHours)];
            hours[^1] = apps.Aggregate(
                default(UsageAmount), (sum, app) => sum + new UsageAmount(app.Received, app.Sent));
            return Task.FromResult<IReadOnlyList<UsageAmount>>(hours);
        }
    }

    private sealed class Verifier : ISignatureVerifier
    {
        public SignatureVerdict Verify(string path, CancellationToken cancellationToken = default) =>
            new(SignatureState.SignedTrusted, "CN=Contoso");

        public IReadOnlyDictionary<string, SignatureVerdict> VerifyMany(
            IReadOnlyCollection<string> paths, CancellationToken cancellationToken = default) =>
            paths.ToDictionary(path => path, path => Verify(path, cancellationToken), StringComparer.OrdinalIgnoreCase);
    }
}

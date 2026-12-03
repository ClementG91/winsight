using System.Globalization;
using System.Net;
using System.Net.Sockets;

using WinSight.Core;
using WinSight.NetConfig;
using WinSight.NetMonitor;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>Which DNS and proxy settings need attention, and which are only listed.</summary>
public sealed class NetworkConfigReportTests
{
    private static readonly SignatureVerdict Contoso = new(SignatureState.SignedTrusted, "CN=Contoso");

    private static NetworkSetting Setting(NetworkSettingKind kind, string value, string subject = "*") =>
        new(kind, "user", subject, value, @"HKEY_CURRENT_USER\x");

    private static Connection Listener(string local, SignatureVerdict signature, string process = "tool") =>
        new("TCP", local, "0.0.0.0:0", "LISTENING", 42, process, $@"C:\{process}.exe", signature);

    private static ToolReport Report(IEnumerable<NetworkSetting> settings, params Connection[] connections) =>
        Adapters.NetworkConfig(new([.. settings]), () => connections, flaggedOnly: false);

    private static ReportItem One(NetworkSetting setting, params Connection[] connections) =>
        Assert.Single(Report([setting], connections).Items);

    private static string? Concern(ReportItem item) => item.Fields.GetValueOrDefault("concern");

    [Theory]
    [InlineData(NetworkSettingKind.ManualDns, "1.1.1.1")]
    [InlineData(NetworkSettingKind.PolicyDns, "127.0.0.1")]
    [InlineData(NetworkSettingKind.NameRule, "10.0.0.1")]
    [InlineData(NetworkSettingKind.Proxy, "proxy.corp:8080")]
    [InlineData(NetworkSettingKind.AutoConfig, "https://corp/p.pac")]
    [InlineData(NetworkSettingKind.ProxyVariable, "http://proxy.corp:8080")]
    public void WhatSomebodyChoseIsListedAndNotFlagged(NetworkSettingKind kind, string value)
    {
        var item = Assert.Single(Adapters.NetworkConfig(
            new([Setting(kind, value)]), () => throw new InvalidOperationException("not needed"), false).Items);

        Assert.Equal((Severity.Info, null, value), (item.Severity, Concern(item), item.Detail));
    }

    [Fact]
    public void AScriptFetchedWithoutEncryptionIsFlagged()
    {
        var item = One(Setting(NetworkSettingKind.AutoConfig, "http://wpad.example/wpad.dat"));

        Assert.Equal((Severity.Notable, "PlainHttpScript"), (item.Severity, Concern(item)));
    }

    [Theory]
    [InlineData(SignatureState.SignedTrusted, SignatureTrustAnchor.Unspecified, Severity.Info, "LocalProxySigned")]
    [InlineData(SignatureState.SignedTrusted, SignatureTrustAnchor.UserInstalledRoot, Severity.Notable, "LocalProxyUnsigned")]
    [InlineData(SignatureState.Unsigned, SignatureTrustAnchor.Unspecified, Severity.Notable, "LocalProxyUnsigned")]
    [InlineData(SignatureState.SignedUntrusted, SignatureTrustAnchor.Unspecified, Severity.Notable, "LocalProxyUnsigned")]
    [InlineData(SignatureState.Unknown, SignatureTrustAnchor.Unspecified, Severity.Unverified, "LocalProxyUnverified")]
    [InlineData(SignatureState.Missing, SignatureTrustAnchor.Unspecified, Severity.Unverified, "LocalProxyUnverified")]
    public void AProxyOnThisComputerIsJudgedByItsProgram(
        SignatureState state, SignatureTrustAnchor anchor, Severity severity, string concern)
    {
        var item = One(
            Setting(NetworkSettingKind.Proxy, "127.0.0.1:8080"),
            Listener("127.0.0.1:8080", new(state, "CN=Somebody", anchor)));

        Assert.Equal((severity, concern), (item.Severity, Concern(item)));
        Assert.Equal((@"C:\tool.exe", "42"), (item.Fields["image"], item.Fields["pid"]));
    }

    [Fact]
    public void TheWorstProgramOnThePortCounts()
    {
        var item = One(
            Setting(NetworkSettingKind.ServiceProxy, "http=127.0.0.1:80;https=127.0.0.1:81"),
            Listener("0.0.0.0:80", Contoso, "good"),
            Listener("[::]:81", SignatureVerdict.Unsigned, "bad"));

        Assert.Equal((Severity.Notable, "bad"), (item.Severity, item.Fields["process"]));
    }

    [Theory]
    [InlineData("127.0.0.1:18080")]
    [InlineData("192.168.1.5:8080")]
    [InlineData("127.0.0.1:80")]
    public void AnotherPortOrAnotherAddressIsNotTheProxy(string local)
    {
        var item = One(
            Setting(NetworkSettingKind.Proxy, "127.0.0.1:8080"), Listener(local, SignatureVerdict.Unsigned));

        Assert.Equal((Severity.Info, "LocalProxyIdle"), (item.Severity, Concern(item)));
    }

    [Fact]
    public void AConnectionThatIsNotListeningIsNotTheProxy()
    {
        var connected = Listener("127.0.0.1:8080", SignatureVerdict.Unsigned) with { State = "ESTABLISHED" };

        Assert.Equal("LocalProxyIdle", Concern(One(Setting(NetworkSettingKind.Proxy, "127.0.0.1:8080"), connected)));
    }

    [Fact]
    public void AScriptOnThisComputerIsJudgedByItsProgramAndNotByItsScheme() =>
        Assert.Equal(
            "LocalProxySigned",
            Concern(One(
                Setting(NetworkSettingKind.AutoConfig, "http://127.0.0.1:9/p.pac"), Listener("127.0.0.1:9", Contoso))));

    [Fact]
    public void FlaggedComesFirstAndAloneWhenAsked()
    {
        var settings = new AcquisitionSnapshot<NetworkSetting>(
            [
                Setting(NetworkSettingKind.ManualDns, "1.1.1.1"),
                Setting(NetworkSettingKind.AutoConfig, "http://a/b"),
                Setting(NetworkSettingKind.Proxy, "127.0.0.1:7"),
            ],
            unreadableSources: 1);

        Connection[] unknown = [Listener("127.0.0.1:7", SignatureVerdict.Unknown)];
        var all = Adapters.NetworkConfig(settings, () => unknown, flaggedOnly: false);
        var flagged = Adapters.NetworkConfig(settings, () => unknown, flaggedOnly: true);

        Assert.Equal("http://a/b", all.Items[0].Fields["value"]);
        Assert.Equal(["AutoConfig", "Proxy", "acquisitionCoverage"], flagged.Items.Select(item => item.Fields["kind"]));
        Assert.Equal("3 network setting(s), 1 flagged, scan incomplete", flagged.Summary);
    }

    [Fact]
    public void AComparisonSeesAChangedServerAndNotAnotherNetwork()
    {
        var before = Report(
        [
            Setting(NetworkSettingKind.ManualDns, "1.1.1.1", "Ethernet (IPv4)"),
            Setting(NetworkSettingKind.DhcpDns, "192.168.1.1", "Wi-Fi (IPv4)"),
        ]);
        var after = Report(
        [
            Setting(NetworkSettingKind.ManualDns, "6.6.6.6", "Ethernet (IPv4)"),
            Setting(NetworkSettingKind.DhcpDns, "10.0.0.1", "Wi-Fi (IPv4)"),
            Setting(NetworkSettingKind.Proxy, "evil:1"),
        ]);

        var changes = ReportComparison.Compare([before], DateTimeOffset.UnixEpoch, [after]).Items;

        Assert.Equal(["added", "modified"], changes.Select(item => item.Fields["change"]).Order());
        Assert.Contains(changes, item => item.Detail == "value: 1.1.1.1 -> 6.6.6.6");
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void TheProgramBehindARealPortIsFound(string address)
    {
        using var listener = new TcpListener(IPAddress.Parse(address), 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var item = Assert.Single(Adapters.NetworkConfig(
            new([Setting(NetworkSettingKind.Proxy, $"localhost:{port}")]),
            () => new ConnectionMonitor(new NativeSignatureVerifier()).Snapshot(),
            flaggedOnly: false).Items);

        Assert.Equal(Environment.ProcessId.ToString(CultureInfo.InvariantCulture), item.Fields["pid"]);
        Assert.Equal(Environment.ProcessPath, item.Fields["image"], ignoreCase: true);
    }

    [Fact]
    public void ThisComputerIsReadWithoutAnyNetworkAccess()
    {
        var report = Adapters.Run("netconfig", allowNetworkLookups: false);

        Assert.Equal("netconfig", report.Tool);
        Assert.All(report.Items, item => Assert.False(string.IsNullOrWhiteSpace(item.Title)));
    }
}

using WinSight.Core;
using WinSight.NetConfig;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>Which ways in need attention, and which are only listed.</summary>
public sealed class RemoteAccessReportTests
{
    private static RemoteAccess Access(RemoteAccessKind kind, bool enabled, params (string Name, string Value)[] settings) =>
        new(kind, enabled, settings.ToDictionary(s => s.Name, s => s.Value), @"HKLM\x");

    private static ToolReport Report(bool flaggedOnly, params RemoteAccess[] access) =>
        Adapters.RemoteAccess(new AcquisitionSnapshot<RemoteAccess>(access), flaggedOnly);

    private static ReportItem One(RemoteAccess access) => Assert.Single(Report(false, access).Items);

    private static string? Concern(ReportItem item) => item.Fields.GetValueOrDefault("concern");

    [Fact]
    public void RemoteDesktopWithNetworkLevelAuthenticationIsListedNotFlagged()
    {
        var item = One(Access(RemoteAccessKind.RemoteDesktop, true, ("nla", "required"), ("port", "3389")));

        Assert.Equal(Severity.Info, item.Severity);
        Assert.Equal("Remote Desktop: on", item.Title);
        Assert.Equal("nla: required; port: 3389", item.Detail);
        Assert.Equal("on", item.Fields["state"]);
        Assert.Equal("RemoteDesktop", item.Fields["kind"]);
        Assert.Equal("3389", item.Fields["port"]);
        Assert.Null(Concern(item));
    }

    [Fact]
    public void RemoteDesktopOnWithoutNetworkLevelAuthenticationIsFlagged()
    {
        var item = One(Access(RemoteAccessKind.RemoteDesktop, true, ("nla", "not required")));

        Assert.Equal(Severity.Notable, item.Severity);
        Assert.Equal("NoNetworkLevelAuthentication", Concern(item));
        Assert.Contains("before they prove who they are", item.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, "BroadRemoteDesktopGroup")]
    [InlineData(false, null)]
    public void ABroadGroupMayUseRemoteDesktopIsFlaggedOnlyWhileItIsOn(bool enabled, string? concern)
    {
        var item = One(Access(RemoteAccessKind.RemoteDesktop, enabled,
            ("nla", "required"), ("users", "Everyone"), ("broadGroup", "Everyone")));

        Assert.Equal(concern, Concern(item));
        Assert.Equal(enabled ? Severity.Notable : Severity.Info, item.Severity);
        Assert.Equal("Everyone", item.Fields["users"]);
    }

    [Fact]
    public void WhoMaySignInIsShownButKeptOutOfTheComparedSettings()
    {
        var item = One(Access(RemoteAccessKind.RemoteDesktop, false,
            ("nla", "required"), ("users", @"PC\zoe"), ("broadGroup", "Everyone")));

        Assert.Equal("nla: required", item.Fields["settings"]);
        Assert.Equal(@"nla: required; users: PC\zoe; broadGroup: Everyone", item.Detail);
        Assert.Equal(@"PC\zoe", item.Fields["users"]);
        Assert.Equal("Everyone", item.Fields["broadGroup"]);
    }

    [Fact]
    public void MissingNetworkLevelAuthenticationIsTheConcernNamedBeforeABroadGroup() =>
        Assert.Equal("NoNetworkLevelAuthentication", Concern(One(Access(RemoteAccessKind.RemoteDesktop, true,
            ("nla", "not required"), ("broadGroup", "Everyone")))));

    [Fact]
    public void RemoteDesktopOffWithoutNetworkLevelAuthenticationIsNotFlagged() =>
        Assert.Equal(Severity.Info, One(Access(RemoteAccessKind.RemoteDesktop, false, ("nla", "not required"))).Severity);

    [Theory]
    [InlineData("control, without consent", true)]
    [InlineData("view, without consent", true)]
    [InlineData("control, with consent", false)]
    [InlineData("not allowed", false)]
    public void ShadowingWithoutConsentIsFlaggedEvenWhileRemoteDesktopIsOff(string shadow, bool flagged)
    {
        var item = One(Access(RemoteAccessKind.RemoteDesktop, false, ("shadow", shadow)));

        Assert.Equal(flagged ? "ShadowWithoutConsent" : null, Concern(item));
        Assert.Equal(flagged ? Severity.Notable : Severity.Info, item.Severity);
    }

    [Theory]
    [InlineData("unencrypted")]
    [InlineData("basic")]
    public void WinRmListeningWithAWeakSettingIsFlagged(string setting)
    {
        var item = One(Access(RemoteAccessKind.RemoteManagement, true, ("listeners", "HTTP"), (setting, "allowed")));

        Assert.Equal("UnprotectedRemoteManagement", Concern(item));
        Assert.Equal("Windows Remote Management (WinRM): on", item.Title);
    }

    [Fact]
    public void WinRmNotListeningIsNotFlaggedWhateverItsPolicies() =>
        Assert.Null(Concern(One(Access(RemoteAccessKind.RemoteManagement, false, ("unencrypted", "allowed")))));

    /// <summary>
    /// Without its listeners, WinRM is "off" only when it is proven stopped and not set to start with
    /// Windows. Running, started with Windows, or not known: whether it listens is unknown.
    /// </summary>
    [Theory]
    [InlineData("automatic", "stopped", Severity.Unverified, "unknown")]
    [InlineData("automatic", "running", Severity.Unverified, "unknown")]
    [InlineData("manual", "stopped", Severity.Info, "off")]
    [InlineData("manual", "running", Severity.Unverified, "unknown")]
    [InlineData("manual", "not readable", Severity.Unverified, "unknown")]
    [InlineData("disabled", "stopped", Severity.Info, "off")]
    public void WinRmWhoseListenersCannotBeReadIsOffOnlyWhenProvenStopped(
        string startup, string service, Severity severity, string state)
    {
        var item = One(Access(
            RemoteAccessKind.RemoteManagement, false,
            ("startup", startup), ("listeners", "not readable without administrator rights"), ("service", service)));

        Assert.Equal((severity, state), (item.Severity, item.Fields["state"]));
        Assert.Equal($"Windows Remote Management (WinRM): {state}", item.Title);
    }

    [Theory]
    [InlineData("HTTP")]
    [InlineData("not readable without administrator rights")]
    public void AnAutomaticWinRmThatIsFlaggedStaysFlagged(string listeners)
    {
        var item = One(Access(
            RemoteAccessKind.RemoteManagement, true, ("startup", "automatic"), ("listeners", listeners), ("basic", "allowed")));

        Assert.Equal((Severity.Notable, "on"), (item.Severity, item.Fields["state"]));
    }

    [Theory]
    [InlineData("stopped", Severity.Info, "off")]
    [InlineData("not readable", Severity.Unverified, "unknown")]
    public void AManualSshServerIsOffOnlyWhenProvenStopped(string service, Severity severity, string state)
    {
        var item = One(Access(RemoteAccessKind.SecureShell, false, ("startup", "manual"), ("service", service)));

        Assert.Equal((severity, state), (item.Severity, item.Fields["state"]));
        Assert.Equal($"OpenSSH server: {state}", item.Title);
    }

    /// <summary>Whether a service runs moves by itself: it is shown, and kept out of the compared settings.</summary>
    [Fact]
    public void WhetherTheServiceRunsIsShownButNotCompared()
    {
        var item = One(Access(RemoteAccessKind.SecureShell, true, ("startup", "manual"), ("service", "running")));

        Assert.Equal("startup: manual", item.Fields["settings"]);
        Assert.Equal("running", item.Fields["service"]);
        Assert.Equal("startup: manual; service: running", item.Detail);
        Assert.Equal("on", item.Fields["state"]);
    }

    [Fact]
    public void RemoteAssistanceAndSshAreListed()
    {
        var report = Report(
            false,
            Access(RemoteAccessKind.RemoteAssistance, true, ("control", "allowed")),
            Access(RemoteAccessKind.SecureShell, false, ("startup", "not installed")));

        Assert.Equal(["Remote Assistance: on", "OpenSSH server: off"], report.Items.Select(item => item.Title));
        Assert.All(report.Items, item => Assert.Equal(Severity.Info, item.Severity));
    }

    [Fact]
    public void FlaggedComeFirstAndTheSummaryCountsWhatIsOn()
    {
        var report = Report(
            false,
            Access(RemoteAccessKind.SecureShell, true),
            Access(RemoteAccessKind.RemoteDesktop, true, ("nla", "not required")),
            Access(RemoteAccessKind.RemoteAssistance, false));

        Assert.Equal(Severity.Notable, report.Items[0].Severity);
        Assert.Equal("3 way(s) in, 2 on, 1 flagged", report.Summary);
    }

    [Fact]
    public void FlaggedOnlyLeavesOutWhatNeedsNoAttention()
    {
        var report = Report(
            true,
            Access(RemoteAccessKind.SecureShell, true),
            Access(RemoteAccessKind.RemoteDesktop, true, ("nla", "not required")));

        Assert.Equal("RemoteDesktop", Assert.Single(report.Items).Fields["kind"]);
    }

    [Fact]
    public void AnIncompleteReadIsSaid()
    {
        var report = Adapters.RemoteAccess(
            new AcquisitionSnapshot<RemoteAccess>([Access(RemoteAccessKind.SecureShell, false)], 2, 0), flaggedOnly: false);

        Assert.Contains(report.Items, item => item.Fields.GetValueOrDefault("kind") == "acquisitionCoverage");
        Assert.Equal("1 way(s) in, 0 on, 0 flagged, scan incomplete", report.Summary);
    }

    [Fact]
    public void ThisComputerProducesAReport() =>
        Assert.Equal("remote", Adapters.RemoteAccess(flaggedOnly: false).Tool);
}

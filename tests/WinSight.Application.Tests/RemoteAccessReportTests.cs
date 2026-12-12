using WinSight.Core;
using WinSight.NetConfig;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>Which ways in need attention, and which are only listed.</summary>
public sealed class RemoteAccessReportTests
{
    private static RemoteAccess Access(RemoteAccessKind kind, bool on, params (string Name, string Value)[] settings) =>
        new(kind, on ? RemoteAccessState.On : RemoteAccessState.Off,
            settings.ToDictionary(s => s.Name, s => s.Value), @"HKLM\x");

    private static RemoteAccess Service(
        RemoteAccessKind kind,
        RemoteAccessState state,
        RemoteAccessSetup configured,
        params (string Name, string Value)[] settings) =>
        Access(kind, on: false, settings) with { State = state, Configured = configured };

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

    /// <summary>
    /// The policy stays risky while the service is stopped: what can start it will answer with it. Only a
    /// WinRM that cannot answer as it is set is left alone.
    /// </summary>
    [Theory]
    [InlineData(RemoteAccessState.On, RemoteAccessSetup.OnDemand, true)]
    [InlineData(RemoteAccessState.On, RemoteAccessSetup.Off, true)]
    [InlineData(RemoteAccessState.Off, RemoteAccessSetup.On, true)]
    [InlineData(RemoteAccessState.Off, RemoteAccessSetup.OnDemand, true)]
    [InlineData(RemoteAccessState.Off, RemoteAccessSetup.Unknown, true)]
    [InlineData(RemoteAccessState.Unknown, RemoteAccessSetup.On, true)]
    [InlineData(RemoteAccessState.Off, RemoteAccessSetup.Off, false)]
    public void AWeakWinRmIsFlaggedByItsSettingsNotByWhatRuns(
        RemoteAccessState state, RemoteAccessSetup configured, bool flagged)
    {
        foreach (var setting in new[] { "unencrypted", "basic" })
        {
            var item = One(Service(RemoteAccessKind.RemoteManagement, state, configured,
                ("listeners", "HTTP"), (setting, "allowed")));

            Assert.Equal(flagged ? "UnprotectedRemoteManagement" : null, Concern(item));
            Assert.Equal(flagged, item.Severity == Severity.Notable);
        }
    }

    /// <summary>
    /// "off" is proven by a stopped service. What its settings will do stays open when the listeners need
    /// administrator rights: worth a mention when WinRM starts with Windows, and not on the manual start
    /// Windows ships with, which every ordinary run would report.
    /// </summary>
    [Theory]
    [InlineData("automatic", RemoteAccessState.Off, Severity.Unverified)]
    [InlineData("manual", RemoteAccessState.Off, Severity.Info)]
    [InlineData("automatic", RemoteAccessState.Unknown, Severity.Unverified)]
    [InlineData("manual", RemoteAccessState.Unknown, Severity.Unverified)]
    public void WinRmWhoseListenersCannotBeRead(string startup, RemoteAccessState state, Severity severity)
    {
        var item = One(Service(RemoteAccessKind.RemoteManagement, state, RemoteAccessSetup.Unknown,
            ("startup", startup), ("listeners", "not readable without administrator rights"))
            with
        { FullyRead = false });

        Assert.Equal(severity, item.Severity);
        Assert.Equal(("unknown", "partial"), (item.Fields["configured"], item.Fields["coverage"]));
        Assert.Equal($"Windows Remote Management (WinRM): {item.Fields["state"]}", item.Title);
    }

    /// <summary>Stopped now and back after a restart: "off" alone would reassure.</summary>
    [Theory]
    [InlineData(RemoteAccessState.Off, RemoteAccessSetup.On, "off, starts with Windows", "on", Severity.Info)]
    [InlineData(RemoteAccessState.Off, RemoteAccessSetup.OnDemand, "off", "onDemand", Severity.Info)]
    [InlineData(RemoteAccessState.On, RemoteAccessSetup.On, "on", "on", Severity.Info)]
    [InlineData(RemoteAccessState.Unknown, RemoteAccessSetup.On, "unknown", "on", Severity.Unverified)]
    [InlineData(RemoteAccessState.Off, RemoteAccessSetup.Off, "off", "off", Severity.Info)]
    public void WhatRunsAndWhatIsSetAreSaidApart(
        RemoteAccessState state, RemoteAccessSetup configured, string said, string field, Severity severity)
    {
        var item = One(Service(RemoteAccessKind.SecureShell, state, configured, ("startup", "x")));

        Assert.Equal($"OpenSSH server: {said}", item.Title);
        Assert.Equal(field, item.Fields["configured"]);
        Assert.Equal(severity, item.Severity);
    }

    [Fact]
    public void NobodyPretendsToHaveReachedThisComputer() =>
        Assert.All(
            Report(false, Access(RemoteAccessKind.RemoteDesktop, true), Service(RemoteAccessKind.SecureShell, RemoteAccessState.On, RemoteAccessSetup.On)).Items,
            item => Assert.Equal("notMeasured", item.Fields["reachability"]));

    [Fact]
    public void TheMembersAreCountedApartFromTheirNames()
    {
        var item = One(Access(RemoteAccessKind.RemoteDesktop, true,
            ("nla", "required"), ("users", @"CONTOSO\Domain Users, PC\zoe"), ("broadGroup", @"CONTOSO\Domain Users"))
            with
        { UserCount = 2, BroadGroupCount = 1 });

        Assert.Equal(("2", "1"), (item.Fields["userCount"], item.Fields["broadGroupCount"]));
        Assert.Contains(@"PC\zoe", item.Detail, StringComparison.Ordinal);
        Assert.StartsWith(
            "nla: required; users: 2 member(s); broadGroup: 1 of them  [", item.DetailWithoutNames, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnreadGroupIsNotCountedAsEmpty()
    {
        var item = One(Access(RemoteAccessKind.RemoteDesktop, true, ("users", "not readable")));

        Assert.Equal("not readable", item.Fields["userCount"]);
        Assert.Equal("users: not readable", item.DetailWithoutNames);
    }

    /// <summary>Whether a service runs moves by itself: it is shown, and kept out of the compared settings.</summary>
    [Fact]
    public void WhetherTheServiceRunsIsShownButNotCompared()
    {
        var item = One(Service(RemoteAccessKind.SecureShell, RemoteAccessState.On, RemoteAccessSetup.OnDemand,
            ("startup", "manual"), ("service", "running")));

        Assert.Equal("startup: manual", item.Fields["settings"]);
        Assert.Equal("running", item.Fields["service"]);
        Assert.Equal("startup: manual; service: running", item.Detail);
        Assert.Equal("on", item.Fields["state"]);
    }

    [Fact]
    public void TheSummaryCountsWhatWillStartWithWindows() =>
        Assert.Equal("2 way(s) in, 0 on, 1 off but set to start with Windows, 0 flagged", Report(
            false,
            Service(RemoteAccessKind.SecureShell, RemoteAccessState.Off, RemoteAccessSetup.On),
            Service(RemoteAccessKind.RemoteManagement, RemoteAccessState.Off, RemoteAccessSetup.OnDemand)).Summary);

    /// <summary>Flagged only keeps what is flagged and what could not be verified.</summary>
    [Fact]
    public void FlaggedOnlyKeepsARiskThatIsStoppedAndAStateThatIsNotKnown()
    {
        var report = Report(
            true,
            Service(RemoteAccessKind.RemoteManagement, RemoteAccessState.Off, RemoteAccessSetup.On, ("basic", "allowed")),
            Service(RemoteAccessKind.SecureShell, RemoteAccessState.Unknown, RemoteAccessSetup.OnDemand),
            Access(RemoteAccessKind.RemoteAssistance, false));

        Assert.Equal(["RemoteManagement", "SecureShell"], report.Items.Select(item => item.Fields["kind"]));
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

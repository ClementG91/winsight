using WinSight.Core;
using WinSight.NetConfig;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// What counts as a change of a way in: its settings, never the moment the report was taken, and never
/// what one of the two reports could not read or did not have yet.
/// </summary>
public sealed class RemoteAccessComparisonTests
{
    private const string Refused = "not readable without administrator rights";

    private static RemoteAccess Service(
        RemoteAccessKind kind,
        string startup,
        RemoteAccessState state,
        string listeners = "HTTP",
        bool weak = false)
    {
        var settings = new Dictionary<string, string> { ["startup"] = startup };
        if (kind == RemoteAccessKind.RemoteManagement)
        {
            settings["listeners"] = listeners;
        }
        settings["service"] = state == RemoteAccessState.On ? "running" : "stopped";
        if (weak)
        {
            settings["basic"] = "allowed";
        }
        return new RemoteAccess(kind, state, settings, @"HKLM\x")
        {
            Configured = listeners == Refused ? RemoteAccessSetup.Unknown
                : listeners == "none" ? RemoteAccessSetup.Off
                : startup == "automatic" ? RemoteAccessSetup.On
                : RemoteAccessSetup.OnDemand,
        };
    }

    private static RemoteAccess Desktop(RemoteAccessState state, params (string Name, string Value)[] settings) =>
        new(RemoteAccessKind.RemoteDesktop, state, settings.ToDictionary(s => s.Name, s => s.Value), @"HKLM\x");

    private static ToolReport Report(params RemoteAccess[] access) =>
        Adapters.RemoteAccess(new AcquisitionSnapshot<RemoteAccess>(access), flaggedOnly: false);

    private static IReadOnlyList<ReportItem> Changes(ToolReport before, ToolReport after) =>
        ReportComparison.Compare([before], DateTimeOffset.UnixEpoch, [after]).Items;

    /// <summary>What an older version wrote: the same rows, without the fields added since.</summary>
    private static ToolReport Without(ToolReport report, params string[] names) => report with
    {
        Items = report.Items.Select(item => item with
        {
            Fields = item.Fields.Where(field => !names.Contains(field.Key)).ToDictionary(),
        }).ToList(),
    };

    private static readonly string[] AddedAfter0165 =
        ["configured", "coverage", "reachability", "userCount", "broadGroupCount"];

    /// <summary>
    /// A service that starts or stops is not a change, automatic or manual. Until 0.16.5 it was one for a
    /// manual service only, because an automatic one was called on while it was stopped.
    /// </summary>
    [Theory]
    [InlineData(RemoteAccessKind.SecureShell, "automatic")]
    [InlineData(RemoteAccessKind.SecureShell, "manual")]
    [InlineData(RemoteAccessKind.RemoteManagement, "automatic")]
    [InlineData(RemoteAccessKind.RemoteManagement, "manual")]
    public void AServiceThatStartsOrStopsIsNotAChange(RemoteAccessKind kind, string startup)
    {
        var stopped = Report(Service(kind, startup, RemoteAccessState.Off, weak: true));
        var running = Report(Service(kind, startup, RemoteAccessState.On, weak: true));

        Assert.Empty(Changes(stopped, running));
        Assert.Empty(Changes(running, stopped));
    }

    [Fact]
    public void AServiceSetToStartWithWindowsIsAChangeEvenWhileItIsStopped()
    {
        var change = Assert.Single(Changes(
            Report(Service(RemoteAccessKind.SecureShell, "manual", RemoteAccessState.Off)),
            Report(Service(RemoteAccessKind.SecureShell, "automatic", RemoteAccessState.Off))));

        Assert.Equal("configured, settings", change.Fields["changedFields"]);
        Assert.Equal(("onDemand", "on"), (change.Fields["previousConfigured"], change.Fields["configured"]));
    }

    [Fact]
    public void AListenerAddedIsAChange()
    {
        var change = Assert.Single(Changes(
            Report(Service(RemoteAccessKind.RemoteManagement, "manual", RemoteAccessState.Off, "none")),
            Report(Service(RemoteAccessKind.RemoteManagement, "manual", RemoteAccessState.Off, "HTTP"))));

        Assert.Equal("configured, settings", change.Fields["changedFields"]);
    }

    [Fact]
    public void AWeakSettingAddedToAStoppedServiceIsAChange()
    {
        var change = Assert.Single(Changes(
            Report(Service(RemoteAccessKind.RemoteManagement, "manual", RemoteAccessState.Off)),
            Report(Service(RemoteAccessKind.RemoteManagement, "manual", RemoteAccessState.Off, weak: true))));

        Assert.Equal("concern, settings, severity", change.Fields["changedFields"]);
        Assert.Equal(Severity.Notable, change.Severity);
    }

    /// <summary>One report taken as administrator and the other not: nothing changed on the computer.</summary>
    [Theory]
    [InlineData("HTTP")]
    [InlineData("none")]
    public void ListenersOnlyOneReportCouldReadAreNotAChange(string listeners)
    {
        var elevated = Report(Service(RemoteAccessKind.RemoteManagement, "automatic", RemoteAccessState.Off, listeners, weak: true));
        var ordinary = Report(Service(RemoteAccessKind.RemoteManagement, "automatic", RemoteAccessState.Off, Refused, weak: true));

        Assert.Empty(Changes(elevated, ordinary));
        Assert.Empty(Changes(ordinary, elevated));
    }

    /// <summary>What both reports read is still compared when the listeners are not.</summary>
    [Fact]
    public void AnotherSettingStillCountsWhenTheListenersWereNotRead()
    {
        var change = Assert.Single(Changes(
            Report(Service(RemoteAccessKind.RemoteManagement, "manual", RemoteAccessState.Off, "none")),
            Report(Service(RemoteAccessKind.RemoteManagement, "automatic", RemoteAccessState.Off, Refused))));

        Assert.Equal("settings", change.Fields["changedFields"]);
    }

    [Fact]
    public void RemoteDesktopTurnedOnIsAChange() =>
        Assert.Equal("state", Assert.Single(Changes(
            Report(Desktop(RemoteAccessState.Off, ("nla", "required"))),
            Report(Desktop(RemoteAccessState.On, ("nla", "required"))))).Fields["changedFields"]);

    [Fact]
    public void ARemoteDesktopThatCouldNotBeReadIsNotAChange() =>
        Assert.Empty(Changes(
            Report(Desktop(RemoteAccessState.On, ("setBy", "local"), ("nla", "not required"))),
            Report(Desktop(RemoteAccessState.Unknown, ("setBy", "not readable"), ("nla", "not readable")))));

    /// <summary>A 0.16.4 or 0.16.5 reference called a stopped automatic service on, and flagged it or not by that.</summary>
    [Theory]
    [InlineData("automatic", RemoteAccessState.Off)]
    [InlineData("manual", RemoteAccessState.Off)]
    [InlineData("manual", RemoteAccessState.On)]
    public void AReferenceOfThePreviousContractSeesNoChange(string startup, RemoteAccessState state)
    {
        var now = Report(
            Service(RemoteAccessKind.RemoteManagement, startup, state, weak: true),
            Service(RemoteAccessKind.SecureShell, startup, state));
        var old = Without(now, AddedAfter0165);
        old = old with
        {
            Items = old.Items.Select(item => item with
            {
                Severity = Severity.Info,
                Fields = new Dictionary<string, string?>(item.Fields)
                {
                    ["state"] = startup == "automatic" ? "on" : "off",
                    ["concern"] = null,
                },
            }).ToList(),
        };

        Assert.Empty(Changes(old, now));
    }

    /// <summary>Before 0.16.4 neither the group nor the services were read.</summary>
    [Fact]
    public void AReferenceOlderThan0164SeesNoChangeAndStillSeesARealOne()
    {
        var now = Report(
            Desktop(RemoteAccessState.On, ("nla", "required"), ("users", "Everyone"), ("broadGroup", "Everyone")),
            Service(RemoteAccessKind.SecureShell, "manual", RemoteAccessState.On));
        var old = Without(now, [.. AddedAfter0165, "users", "broadGroup", "service"]);
        old = old with
        {
            Items = old.Items.Select(item => item with
            {
                Severity = Severity.Info,
                Fields = new Dictionary<string, string?>(item.Fields) { ["concern"] = null },
            }).ToList(),
        };

        Assert.Empty(Changes(old, now));

        var later = Report(
            Desktop(RemoteAccessState.Off, ("nla", "required"), ("users", "none")),
            Service(RemoteAccessKind.SecureShell, "automatic", RemoteAccessState.On));
        Assert.Equal(["state", "settings"], Changes(old, later).Select(change => change.Fields["changedFields"]));
    }

    [Fact]
    public void AChangedMembershipCarriesBothNumbersAndADetailWithoutNames()
    {
        var change = Assert.Single(Changes(
            Report(Desktop(RemoteAccessState.Off, ("users", @"PC\zoe")) with { UserCount = 1, BroadGroupCount = 0 }),
            Report(Desktop(RemoteAccessState.Off, ("users", @"PC\alice, PC\zoe")) with { UserCount = 2, BroadGroupCount = 0 })));

        Assert.Equal(("1", "2"), (change.Fields["previousUserCount"], change.Fields["userCount"]));
        Assert.Equal("users", change.Fields["changedFields"]);
        Assert.Equal("users changed", change.DetailWithoutNames);
        Assert.Equal(@"users: PC\zoe -> PC\alice, PC\zoe", change.Detail);
    }
}

using System.Security.AccessControl;
using System.Security.Principal;

using Microsoft.Win32;

using WinSight.Core;

using Xunit;

namespace WinSight.NetConfig.Tests;

/// <summary>The ways in, as Windows writes them, in a registry key of the test.</summary>
public sealed class RemoteAccessReaderTests : IDisposable
{
    private const string TerminalServer = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    private const string Listener = TerminalServer + @"\WinStations\RDP-Tcp";
    private const string Policy = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    private const string Assistance = @"SYSTEM\CurrentControlSet\Control\Remote Assistance";
    private const string Services = @"SYSTEM\CurrentControlSet\Services";
    private const string WsMan = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener";
    private const string WinRmPolicy = @"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service";

    private readonly string _root = $@"Software\WinSight-Tests\{Guid.NewGuid():N}";
    private readonly RegistryKey _machine;

    public RemoteAccessReaderTests() => _machine = Registry.CurrentUser.CreateSubKey(_root);

    public void Dispose()
    {
        _machine.Dispose();
        Registry.CurrentUser.DeleteSubKeyTree(_root);
    }

    private void Set(string path, string name, object value)
    {
        using var key = _machine.CreateSubKey(path);
        key.SetValue(name, value);
    }

    private GroupMembership _remoteDesktopUsers = GroupMembership.Read([]);

    private readonly Dictionary<string, ServiceRunState> _services = new(StringComparer.OrdinalIgnoreCase);

    private AcquisitionSnapshot<RemoteAccess> Read() => RemoteAccessReader.Read(
        _machine, () => _remoteDesktopUsers, name => _services.GetValueOrDefault(name, ServiceRunState.Stopped));

    private RemoteAccess Access(RemoteAccessKind kind) => Assert.Single(Read().Items, access => access.Kind == kind);

    [Fact]
    public void EveryWayInIsListedEvenWhenNothingIsSet()
    {
        var read = Read();

        Assert.Equal(Enum.GetValues<RemoteAccessKind>(), read.Items.Select(access => access.Kind));
        Assert.All(read.Items, access => Assert.Equal(RemoteAccessState.Off, access.State));
        Assert.Equal(0, read.UnreadableSources);
    }

    [Fact]
    public void RemoteDesktopAsWindowsShipsItIsOffWithNetworkLevelAuthentication()
    {
        Set(TerminalServer, "fDenyTSConnections", 1);

        var rdp = Access(RemoteAccessKind.RemoteDesktop);

        Assert.Equal(RemoteAccessState.Off, rdp.State);
        Assert.Equal("required", rdp.Settings["nla"]);
        Assert.Equal("3389", rdp.Settings["port"]);
        Assert.Equal("local", rdp.Settings["setBy"]);
        Assert.Equal(@"HKLM\" + TerminalServer, rdp.Location);
    }

    [Fact]
    public void RemoteDesktopTurnedOnWithoutNetworkLevelAuthenticationOnAnotherPort()
    {
        Set(TerminalServer, "fDenyTSConnections", 0);
        Set(Listener, "UserAuthentication", 0);
        Set(Listener, "PortNumber", 13389);
        Set(Listener, "SecurityLayer", 0);

        var rdp = Access(RemoteAccessKind.RemoteDesktop);

        Assert.Equal(RemoteAccessState.On, rdp.State);
        Assert.Equal("not required", rdp.Settings["nla"]);
        Assert.Equal("13389", rdp.Settings["port"]);
        Assert.Equal("RDP", rdp.Settings["securityLayer"]);
    }

    /// <summary>Windows applies a policy over the local setting, both ways.</summary>
    [Theory]
    [InlineData(1, 0, true)]
    [InlineData(0, 1, false)]
    public void APolicyWinsOverTheLocalSetting(int local, int policy, bool enabled)
    {
        Set(TerminalServer, "fDenyTSConnections", local);
        Set(Policy, "fDenyTSConnections", policy);
        Set(Listener, "UserAuthentication", 0);
        Set(Policy, "UserAuthentication", 1);

        var rdp = Access(RemoteAccessKind.RemoteDesktop);

        Assert.Equal(enabled ? RemoteAccessState.On : RemoteAccessState.Off, rdp.State);
        Assert.Equal("policy", rdp.Settings["setBy"]);
        Assert.Equal("required", rdp.Settings["nla"]);
    }

    [Theory]
    [InlineData(0, "not allowed")]
    [InlineData(1, "control, with consent")]
    [InlineData(2, "control, without consent")]
    [InlineData(3, "view, with consent")]
    [InlineData(4, "view, without consent")]
    [InlineData(9, "9")]
    public void ShadowingIsNamed(int value, string expected)
    {
        Set(Policy, "Shadow", value);

        Assert.Equal(expected, Access(RemoteAccessKind.RemoteDesktop).Settings["shadow"]);
    }

    [Theory]
    [InlineData(1, "negotiate")]
    [InlineData(2, "TLS")]
    [InlineData(7, "7")]
    public void TheSecurityLayerIsNamedAndAPolicyWins(int policy, string expected)
    {
        Set(Listener, "SecurityLayer", 0);
        Set(Policy, "SecurityLayer", policy);

        Assert.Equal(expected, Access(RemoteAccessKind.RemoteDesktop).Settings["securityLayer"]);
    }

    [Fact]
    public void ShadowingAndTheSecurityLayerAreLeftOutWhenNotSet()
    {
        var settings = Access(RemoteAccessKind.RemoteDesktop).Settings;

        Assert.False(settings.ContainsKey("shadow"));
        Assert.False(settings.ContainsKey("securityLayer"));
    }

    [Fact]
    public void RemoteAssistanceWithControl()
    {
        Set(Assistance, "fAllowToGetHelp", 1);
        Set(Assistance, "fAllowFullControl", 1);

        var help = Access(RemoteAccessKind.RemoteAssistance);

        Assert.Equal(RemoteAccessState.On, help.State);
        Assert.Equal("allowed", help.Settings["control"]);
        Assert.Equal("local", help.Settings["setBy"]);
        Assert.False(help.Settings.ContainsKey("unsolicited"));
    }

    [Fact]
    public void RemoteAssistanceTurnedOffByPolicyAndOfferedWithoutInvitation()
    {
        Set(Assistance, "fAllowToGetHelp", 1);
        Set(Policy, "fAllowToGetHelp", 0);
        Set(Policy, "fAllowUnsolicited", 1);
        Set(Policy, "fAllowFullControl", 0);
        Set(Assistance, "fAllowFullControl", 1);

        var help = Access(RemoteAccessKind.RemoteAssistance);

        Assert.Equal(RemoteAccessState.Off, help.State);
        Assert.Equal("policy", help.Settings["setBy"]);
        Assert.Equal("view only", help.Settings["control"]);
        Assert.Equal("allowed", help.Settings["unsolicited"]);
    }

    [Fact]
    public void WinRmListeningWithItsTransports()
    {
        Set(Services + @"\WinRM", "Start", 2);
        _machine.CreateSubKey(WsMan + @"\*+HTTP").Dispose();
        _machine.CreateSubKey(WsMan + @"\*+https").Dispose();
        _machine.CreateSubKey(WsMan + @"\IP:10.0.0.5+HTTP").Dispose();
        _machine.CreateSubKey(WsMan + @"\odd").Dispose();
        Set(WinRmPolicy, "AllowUnencryptedTraffic", 1);
        Set(WinRmPolicy, "AllowBasic", 1);
        _services["WinRM"] = ServiceRunState.Running;

        var winrm = Access(RemoteAccessKind.RemoteManagement);

        Assert.Equal(RemoteAccessState.On, winrm.State);
        Assert.Equal("automatic", winrm.Settings["startup"]);
        Assert.Equal("HTTP, HTTPS, odd", winrm.Settings["listeners"]);
        Assert.Equal("allowed", winrm.Settings["unencrypted"]);
        Assert.Equal("allowed", winrm.Settings["basic"]);
    }

    /// <summary>
    /// A listener answers only while WinRM is seen running, whatever its startup. What the startup will do
    /// later is said apart. Until 0.16.5 "automatic" alone was called on, stopped or not.
    /// </summary>
    [Theory]
    [InlineData(2, ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.On)]
    [InlineData(2, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.On)]
    [InlineData(2, ServiceRunState.Unknown, RemoteAccessState.Unknown, RemoteAccessSetup.On)]
    [InlineData(3, ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.OnDemand)]
    [InlineData(3, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.OnDemand)]
    [InlineData(3, ServiceRunState.Unknown, RemoteAccessState.Unknown, RemoteAccessSetup.OnDemand)]
    [InlineData(3, ServiceRunState.Changing, RemoteAccessState.Unknown, RemoteAccessSetup.OnDemand)]
    [InlineData(3, ServiceRunState.Paused, RemoteAccessState.Unknown, RemoteAccessSetup.OnDemand)]
    [InlineData(4, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.Off)]
    [InlineData(4, ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.Off)]
    [InlineData(7, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.Unknown)]
    public void WinRmWithAListenerIsOnOnlyWhileItsServiceRuns(
        int start, ServiceRunState service, RemoteAccessState state, RemoteAccessSetup configured)
    {
        Set(Services + @"\WinRM", "Start", start);
        _machine.CreateSubKey(WsMan + @"\*+HTTP").Dispose();
        _services["WinRM"] = service;

        var winrm = Access(RemoteAccessKind.RemoteManagement);

        Assert.Equal((state, configured), (winrm.State, winrm.Configured));
        Assert.Equal(service != ServiceRunState.Unknown, winrm.FullyRead);
    }

    [Fact]
    public void WinRmWithoutAListenerIsOffAndItsPoliciesAreLeftOutWhenNotSet()
    {
        Set(Services + @"\WinRM", "Start", 2);
        Set(WinRmPolicy, "AllowBasic", 0);
        _services["WinRM"] = ServiceRunState.Running;

        var winrm = Access(RemoteAccessKind.RemoteManagement);

        Assert.Equal(RemoteAccessState.Off, winrm.State);
        Assert.Equal(RemoteAccessSetup.Off, winrm.Configured);
        Assert.Equal("none", winrm.Settings["listeners"]);
        Assert.False(winrm.Settings.ContainsKey("basic"));
        Assert.False(winrm.Settings.ContainsKey("unencrypted"));
    }

    /// <summary>
    /// The OpenSSH server is on while it is seen running, whatever its startup, and off only when proven
    /// stopped or absent. A pause, a transition or a refusal proves neither.
    /// </summary>
    [Theory]
    [InlineData(null, ServiceRunState.NotInstalled, RemoteAccessState.Off, RemoteAccessSetup.Off, "not installed", null)]
    [InlineData(2, ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.On, "automatic", "running")]
    [InlineData(2, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.On, "automatic", "stopped")]
    [InlineData(2, ServiceRunState.Changing, RemoteAccessState.Unknown, RemoteAccessSetup.On, "automatic", "changing")]
    [InlineData(2, ServiceRunState.Paused, RemoteAccessState.Unknown, RemoteAccessSetup.On, "automatic", "paused")]
    [InlineData(2, ServiceRunState.Unknown, RemoteAccessState.Unknown, RemoteAccessSetup.On, "automatic", "not readable")]
    [InlineData(0, ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.On, "automatic", "running")]
    [InlineData(1, ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.On, "automatic", "running")]
    [InlineData(3, ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.OnDemand, "manual", "running")]
    [InlineData(3, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.OnDemand, "manual", "stopped")]
    [InlineData(3, ServiceRunState.Unknown, RemoteAccessState.Unknown, RemoteAccessSetup.OnDemand, "manual", "not readable")]
    [InlineData(4, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.Off, "disabled", "stopped")]
    [InlineData(4, ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.Off, "disabled", "running")]
    [InlineData(9, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.Unknown, "unknown", "stopped")]
    public void WhatTheSshServerDoesNowAndWhatItsStartupWillDoAreTwoAnswers(
        int? start, ServiceRunState service, RemoteAccessState state, RemoteAccessSetup configured,
        string startup, string? running)
    {
        if (start is { } value)
        {
            Set(Services + @"\sshd", "Start", value);
        }
        _services["sshd"] = service;

        var ssh = Access(RemoteAccessKind.SecureShell);

        Assert.Equal((state, configured, startup), (ssh.State, ssh.Configured, ssh.Settings["startup"]));
        Assert.Equal(running, ssh.Settings.GetValueOrDefault("service"));
    }

    /// <summary>The states of SERVICE_STATUS_PROCESS, in the order Windows numbers them.</summary>
    [Theory]
    [InlineData(1, ServiceRunState.Stopped)]
    [InlineData(2, ServiceRunState.Changing)]
    [InlineData(3, ServiceRunState.Changing)]
    [InlineData(4, ServiceRunState.Running)]
    [InlineData(5, ServiceRunState.Changing)]
    [InlineData(6, ServiceRunState.Changing)]
    [InlineData(7, ServiceRunState.Paused)]
    [InlineData(0, ServiceRunState.Unknown)]
    [InlineData(8, ServiceRunState.Unknown)]
    public void OnlyRunningIsCalledRunning(uint native, ServiceRunState expected) =>
        Assert.Equal(expected, ServiceStatus.FromNative(native));

    [Fact]
    public void AServiceNotInstalledIsNotAskedAbout()
    {
        var asked = new List<string>();

        RemoteAccessReader.Read(_machine, () => _remoteDesktopUsers, name =>
        {
            asked.Add(name);
            return ServiceRunState.Stopped;
        });

        Assert.Empty(asked);
    }

    [Fact]
    public void TheServiceManagerOfThisComputerIsReadWithoutElevation()
    {
        Assert.NotEqual(ServiceRunState.Unknown, ServiceStatus.Read("WinRM"));
        Assert.Equal(ServiceRunState.NotInstalled, ServiceStatus.Read("WinSight-no-such-service-" + Guid.NewGuid().ToString("N")));
    }

    [Fact]
    public void AValueOfTheWrongTypeCountsAsNotSet()
    {
        Set(TerminalServer, "fDenyTSConnections", "0");
        Set(Listener, "PortNumber", "13389");

        var rdp = Access(RemoteAccessKind.RemoteDesktop);

        Assert.Equal(RemoteAccessState.Off, rdp.State);
        Assert.Equal("3389", rdp.Settings["port"]);
    }

    /// <summary>A key Windows refuses is counted, so the report says it is incomplete.</summary>
    [Fact]
    public void ARefusedKeyIsCounted()
    {
        var read = ReadRefusing(Assistance);

        Assert.Equal(1, read.UnreadableSources);
        var help = Assert.Single(read.Items, access => access.Kind == RemoteAccessKind.RemoteAssistance);
        Assert.Equal(RemoteAccessState.Unknown, help.State);
        Assert.Equal("not readable", help.Settings["control"]);
        Assert.False(help.FullyRead);
    }

    /// <summary>A refused key is not an absent one: "off" and "not installed" would both be made up.</summary>
    [Fact]
    public void ARefusedRemoteDesktopKeyIsNotCalledOff()
    {
        Set(TerminalServer, "fDenyTSConnections", 0);

        var rdp = Assert.Single(ReadRefusing(TerminalServer).Items, access => access.Kind == RemoteAccessKind.RemoteDesktop);

        Assert.Equal(RemoteAccessState.Unknown, rdp.State);
        Assert.False(rdp.FullyRead);
    }

    [Fact]
    public void ARefusedRemoteDesktopPolicyLeavesWhatItDecidesUnread()
    {
        Set(TerminalServer, "fDenyTSConnections", 1);

        var rdp = Assert.Single(ReadRefusing(Policy).Items, access => access.Kind == RemoteAccessKind.RemoteDesktop);

        Assert.Equal(RemoteAccessState.Unknown, rdp.State);
        Assert.Equal(("not readable", "not readable"), (rdp.Settings["setBy"], rdp.Settings["nla"]));
    }

    [Theory]
    [InlineData(ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.Unknown)]
    [InlineData(ServiceRunState.Running, RemoteAccessState.On, RemoteAccessSetup.Unknown)]
    [InlineData(ServiceRunState.NotInstalled, RemoteAccessState.Off, RemoteAccessSetup.Off)]
    public void ARefusedServiceKeyIsNotCalledNotInstalled(
        ServiceRunState service, RemoteAccessState state, RemoteAccessSetup configured)
    {
        _services["sshd"] = service;

        var read = ReadRefusing(Services + @"\sshd");
        var ssh = Assert.Single(read.Items, access => access.Kind == RemoteAccessKind.SecureShell);

        Assert.Equal("not readable", ssh.Settings["startup"]);
        Assert.Equal((state, configured), (ssh.State, ssh.Configured));
        Assert.False(ssh.FullyRead);
        Assert.Equal(1, read.UnreadableSources);
    }

    /// <summary>Reads while Windows refuses one key to this account.</summary>
    private AcquisitionSnapshot<RemoteAccess> ReadRefusing(string path)
    {
        using var key = _machine.CreateSubKey(path);
        var me = WindowsIdentity.GetCurrent().User!;
        var security = key.GetAccessControl();
        // This key alone: the keys under it stay readable.
        var deny = new RegistryAccessRule(me, RegistryRights.QueryValues, AccessControlType.Deny);
        security.AddAccessRule(deny);
        key.SetAccessControl(security);
        try
        {
            return Read();
        }
        finally
        {
            security.RemoveAccessRule(deny);
            key.SetAccessControl(security);
        }
    }

    /// <summary>
    /// Windows lets only administrators read the WinRM listeners. That is said in the row, not counted
    /// as an incomplete read: every ordinary run would otherwise end with a flag.
    /// </summary>
    [Theory]
    [InlineData(2, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.Unknown)]
    [InlineData(2, ServiceRunState.Running, RemoteAccessState.Unknown, RemoteAccessSetup.Unknown)]
    [InlineData(3, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.Unknown)]
    [InlineData(4, ServiceRunState.Stopped, RemoteAccessState.Off, RemoteAccessSetup.Off)]
    public void RefusedWinRmListenersAreSaidInTheRowNotCounted(
        int start, ServiceRunState service, RemoteAccessState state, RemoteAccessSetup configured)
    {
        Set(Services + @"\WinRM", "Start", start);
        _machine.CreateSubKey(WsMan + @"\*+HTTP").Dispose();
        _services["WinRM"] = service;

        var read = ReadRefusing(WsMan);
        var winrm = Assert.Single(read.Items, access => access.Kind == RemoteAccessKind.RemoteManagement);

        Assert.Equal(0, read.UnreadableSources);
        Assert.Equal((state, configured), (winrm.State, winrm.Configured));
        Assert.Equal("not readable without administrator rights", winrm.Settings["listeners"]);
        Assert.False(winrm.FullyRead);
    }

    [Fact]
    public void ThisComputerIsReadWithoutError() =>
        Assert.Equal(4, RemoteAccessReader.Read().Items.Count);

    [Fact]
    public void AnEmptyRemoteDesktopGroupIsSaid()
    {
        var rdp = Access(RemoteAccessKind.RemoteDesktop);

        Assert.Equal("none", rdp.Settings["users"]);
        Assert.False(rdp.Settings.ContainsKey("broadGroup"));
    }

    [Fact]
    public void TheMembersOfTheRemoteDesktopGroupAreNamedInOrder()
    {
        _remoteDesktopUsers = GroupMembership.Read(
        [
            new GroupMember(@"PC\zoe", "S-1-5-21-1-2-3-1002"),
            new GroupMember(@"CONTOSO\Help Desk", "S-1-5-21-4-5-6-1105"),
        ]);

        var rdp = Access(RemoteAccessKind.RemoteDesktop);

        Assert.Equal(@"CONTOSO\Help Desk, PC\zoe", rdp.Settings["users"]);
        Assert.Equal((2, 0), (rdp.UserCount, rdp.BroadGroupCount));
        Assert.False(rdp.Settings.ContainsKey("broadGroup"));
        Assert.Equal(0, Read().UnreadableSources);
    }

    [Theory]
    [InlineData("S-1-1-0")]          // Everyone
    [InlineData("S-1-5-7")]          // Anonymous
    [InlineData("S-1-5-11")]         // Authenticated Users
    [InlineData("S-1-5-32-545")]     // Users
    [InlineData("S-1-5-32-546")]     // Guests
    [InlineData("S-1-5-21-1-2-3-513")] // Domain Users, or None on a computer outside a domain
    [InlineData("S-1-5-21-1-2-3-514")] // Domain Guests
    public void AGroupOfEveryAccountInTheRemoteDesktopGroupIsNamed(string sid)
    {
        _remoteDesktopUsers = GroupMembership.Read(
        [
            new GroupMember(@"PC\zoe", "S-1-5-21-1-2-3-1002"),
            new GroupMember("Broad", sid),
        ]);

        var rdp = Access(RemoteAccessKind.RemoteDesktop);

        Assert.Equal("Broad", rdp.Settings["broadGroup"]);
        Assert.Equal((2, 1), (rdp.UserCount, rdp.BroadGroupCount));
        Assert.Equal(@"Broad, PC\zoe", rdp.Settings["users"]);
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-512")]  // Domain Admins: few accounts, not broad
    [InlineData("S-1-5-32-544")]        // Administrators
    [InlineData("S-1-5-21-513")]        // too short to be a domain account
    public void ANarrowGroupIsNotCalledBroad(string sid)
    {
        _remoteDesktopUsers = GroupMembership.Read([new GroupMember("Narrow", sid)]);

        Assert.False(Access(RemoteAccessKind.RemoteDesktop).Settings.ContainsKey("broadGroup"));
    }

    [Fact]
    public void ARefusedGroupReadIsSaidAndCounted()
    {
        _remoteDesktopUsers = GroupMembership.Refused(5);

        var read = Read();
        var rdp = Assert.Single(read.Items, access => access.Kind == RemoteAccessKind.RemoteDesktop);

        Assert.Equal("not readable", rdp.Settings["users"]);
        Assert.Null(rdp.UserCount);
        Assert.False(rdp.Settings.ContainsKey("broadGroup"));
        Assert.Equal(1, read.UnreadableSources);
    }

    /// <summary>
    /// Any signed-in account may list a local group: the read needs no elevation. The group exists on
    /// every edition WinSight supports, empty unless somebody added an account.
    /// </summary>
    [Fact]
    public void TheRemoteDesktopGroupOfThisComputerIsReadWithoutElevation()
    {
        var membership = RemoteDesktopUsers.Read();

        Assert.True(membership.Error == 0, $"error {membership.Error}");
        Assert.NotNull(membership.Members);
        Assert.All(membership.Members, member => Assert.StartsWith("S-1-", member.Sid, StringComparison.Ordinal));
    }
}

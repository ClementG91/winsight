using System.Buffers.Binary;
using System.Text;

using Microsoft.Win32;

using WinSight.Core;

using Xunit;

namespace WinSight.NetConfig.Tests;

/// <summary>The settings as Windows writes them, in a registry key of the test.</summary>
public sealed class NetworkConfigReaderTests : IDisposable
{
    private const string Interfaces = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    private const string Interfaces6 = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";
    private const string Names =
        @"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";
    private const string Internet = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings";

    private readonly string _root = $@"Software\WinSight-Tests\{Guid.NewGuid():N}";
    private readonly RegistryKey _machine;
    private readonly RegistryKey _user;

    public NetworkConfigReaderTests()
    {
        _machine = Registry.CurrentUser.CreateSubKey(_root + @"\HKLM");
        _user = Registry.CurrentUser.CreateSubKey(_root + @"\HKCU");
    }

    public void Dispose()
    {
        _machine.Dispose();
        _user.Dispose();
        Registry.CurrentUser.DeleteSubKeyTree(_root);
    }

    private AcquisitionSnapshot<NetworkSetting> Read() => NetworkConfigReader.Read(_machine, _user);

    private NetworkSetting One() => Assert.Single(Read().Items);

    private static void Set(RegistryKey hive, string path, string name, object value)
    {
        using var key = hive.CreateSubKey(path);
        key.SetValue(name, value);
    }

    private static string[] Several(params string[] texts) => texts;

    private static byte[] Blob(int flags, params string[] texts)
    {
        var data = new List<byte>();
        Number(0x46);
        Number(3);
        Number(flags);
        foreach (var text in texts)
        {
            Number(text.Length);
            data.AddRange(Encoding.Latin1.GetBytes(text));
        }
        data.AddRange(new byte[32]);
        return [.. data];

        void Number(int value)
        {
            var bytes = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
            data.AddRange(bytes);
        }
    }

    [Fact]
    public void NothingSetIsNothingFound()
    {
        Assert.Empty(Read().Items);
        Assert.True(Read().IsComplete);
    }

    [Fact]
    public void WhatWasTypedWinsOverWhatTheNetworkHandedOut()
    {
        Set(_machine, Interfaces + @"\{a}", "DhcpNameServer", "192.168.1.1 192.168.1.2");
        Set(_machine, Interfaces + @"\{a}", "NameServer", "");
        Set(_machine, Names + @"\{a}\Connection", "Name", "Ethernet");
        var dhcp = One();
        Assert.Equal(
            (NetworkSettingKind.DhcpDns, "machine", "Ethernet (IPv4)", "192.168.1.1, 192.168.1.2"),
            (dhcp.Kind, dhcp.Scope, dhcp.Subject, dhcp.Value));

        Set(_machine, Interfaces + @"\{a}", "NameServer", "1.1.1.1,9.9.9.9");
        var manual = One();
        Assert.Equal((NetworkSettingKind.ManualDns, "1.1.1.1, 9.9.9.9"), (manual.Kind, manual.Value));
        Assert.EndsWith(Interfaces + @"\{a}", manual.Location, StringComparison.Ordinal);

        Set(_machine, Interfaces + @"\{a}", "ProfileNameServer", "8.8.8.8");
        Assert.Equal("8.8.8.8", One().Value);
    }

    [Fact]
    public void AnAdapterWithoutANameKeepsItsIdentifier()
    {
        Set(_machine, Interfaces6 + @"\{a}", "NameServer", "2606:4700:4700::1111");

        Assert.Equal("{a} (IPv6)", One().Subject);
    }

    [Fact]
    public void TheIpv6ServersOfANetworkAreReadFromTheirBytes()
    {
        var servers = Several("fe80::1", "2606:4700:4700::1111")
            .SelectMany(address => System.Net.IPAddress.Parse(address).GetAddressBytes()).ToArray();
        Set(_machine, Interfaces6 + @"\{a}", "Dhcpv6DNSServers", servers);

        Assert.Equal("fe80::1, 2606:4700:4700::1111", One().Value);
    }

    [Fact]
    public void BytesThatAreNotWholeAddressesAreNotRead()
    {
        Set(_machine, Interfaces6 + @"\{a}", "Dhcpv6DNSServers", new byte[17]);

        Assert.Empty(Read().Items);
    }

    [Fact]
    public void PoliciesAndNameRulesAreRead()
    {
        const string policy = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
        Set(_machine, policy, "NameServer", "10.0.0.1");
        Set(_machine, policy + @"\DnsPolicyConfig\{r}", "Name", Several(".corp.example", ".lab.example"));
        Set(_machine, policy + @"\DnsPolicyConfig\{r}", "GenericDNSServers", "10.0.0.2;10.0.0.3");
        const string local = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
        Set(_machine, local + @"\{s}", "Name", Several("."));

        Assert.Equal(
            [
                (NetworkSettingKind.PolicyDns, "policy", "*", "10.0.0.1"),
                (NetworkSettingKind.NameRule, "policy", ".corp.example, .lab.example", "10.0.0.2, 10.0.0.3"),
                (NetworkSettingKind.NameRule, "machine", ".", "-"),
            ],
            Read().Items.Select(setting => (setting.Kind, setting.Scope, setting.Subject, setting.Value)));
    }

    [Fact]
    public void ADisabledProxyIsNotOne()
    {
        Set(_user, Internet, "ProxyServer", "127.0.0.1:8080");
        Set(_user, Internet, "ProxyEnable", 0);
        Set(_user, Internet + @"\Connections", "DefaultConnectionSettings", Blob(9, "127.0.0.1:8080", "", "http://a/b"));

        Assert.Empty(Read().Items);
    }

    [Fact]
    public void AProxyWrittenInBothPlacesIsSaidOnce()
    {
        Set(_user, Internet, "ProxyServer", "bob:s3cret@proxy.corp:8080");
        Set(_user, Internet, "ProxyEnable", 1);
        Set(_user, Internet + @"\Connections", "DefaultConnectionSettings", Blob(3, "bob:s3cret@proxy.corp:8080", "", ""));
        Set(_user, Internet + @"\Connections", "SavedLegacySettings", Blob(3, "old:1", "", ""));

        var proxy = One();
        Assert.Equal((NetworkSettingKind.Proxy, "user", "*", "***@proxy.corp:8080"), (proxy.Kind, proxy.Scope, proxy.Subject, proxy.Value));
    }

    [Fact]
    public void AValueWrittenAloneIsSeenWhateverTheBinaryOneSays()
    {
        Set(_user, Internet, "AutoConfigURL", "http://evil.example/p.pac");
        Set(_user, Internet + @"\Connections", "DefaultConnectionSettings", Blob(9, "", "", ""));

        Assert.Equal((NetworkSettingKind.AutoConfig, "http://evil.example/p.pac"), (One().Kind, One().Value));
    }

    [Fact]
    public void EachVpnConnectionHasItsOwnProxyAndScript()
    {
        Set(_user, Internet + @"\Connections", "Work VPN", Blob(7, "proxy.corp:8080", "<local>", "https://corp/p.pac"));

        Assert.Equal(
            [(NetworkSettingKind.Proxy, "Work VPN", "proxy.corp:8080"), (NetworkSettingKind.AutoConfig, "Work VPN", "https://corp/p.pac")],
            Read().Items.Select(setting => (setting.Kind, setting.Subject, setting.Value)));
    }

    [Fact]
    public void TheProxyOfServicesAndThePoliciesAreRead()
    {
        // Exactly what `netsh winhttp set proxy 127.0.0.1:8080` leaves: no third string.
        Set(_machine, Internet + @"\Connections", "WinHttpSettings", Blob(3, "127.0.0.1:8080", "<local>")[..^32]);
        Set(_machine, @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings", "AutoConfigURL", "https://corp/p.pac");

        Assert.Equal(
            [(NetworkSettingKind.ServiceProxy, "machine"), (NetworkSettingKind.AutoConfig, "policy")],
            Read().Items.Select(setting => (setting.Kind, setting.Scope)));
        Assert.True(Read().IsComplete);
    }

    [Fact]
    public void ProxyVariablesAreReadWithoutTheirPassword()
    {
        Set(_user, "Environment", "HTTPS_PROXY", "http://bob:s3cret@proxy.corp:8080");
        Set(_machine, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "http_proxy", "a:1");

        Assert.Equal(
            [("user", "HTTPS_PROXY", "http://***@proxy.corp:8080"), ("machine", "HTTP_PROXY", "a:1")],
            Read().Items.Select(setting => (setting.Scope, setting.Subject, setting.Value)));
    }

    public static TheoryData<byte[]> Unreadable => new()
    {
        Array.Empty<byte>(),
        new byte[11],
        Blob(3, "proxy")[..14],
        Blob(3, "proxy")[..20],
        Blob(3)[..12].Concat(new byte[] { 0xff, 0xff, 0xff, 0xff }).Concat(new byte[40]).ToArray(),
        Blob(3)[..12].Concat(new byte[] { 0xff, 0xff, 0xff, 0x7f }).Concat(new byte[40]).ToArray(),
    };

    [Theory]
    [MemberData(nameof(Unreadable))]
    public void ABinaryValueThatDoesNotFitIsCounted(byte[] data)
    {
        Set(_user, Internet + @"\Connections", "DefaultConnectionSettings", data);

        Assert.Equal((0, 1), (Read().Items.Count, Read().UnreadableItems));
    }

    [Fact]
    public void AValueOfTheWrongTypeIsNotFatal()
    {
        Set(_user, Internet + @"\Connections", "DefaultConnectionSettings", "text");
        Set(_user, Internet, "ProxyEnable", "1");
        Set(_user, Internet, "ProxyServer", 5);
        Set(_machine, Interfaces + @"\{a}", "NameServer", 5);

        Assert.Equal((0, 1), (Read().Items.Count, Read().UnreadableItems));
    }

    [Fact]
    public void AHugeValueIsCutShort()
    {
        Set(_user, Internet, "AutoConfigURL", "https://" + new string('a', 100_000));

        Assert.True(One().Value.Length < NetworkConfigReader.MaxValueLength + 20);
    }

    [Fact]
    public void TheSettingsOfThisComputerAreReadCompletely() =>
        Assert.Equal(0, NetworkConfigReader.Read().UnreadableSources);
}

using System.Net;
using System.Security;

using Microsoft.Win32;

using WinSight.Core;

namespace WinSight.NetConfig;

/// <summary>
/// Reads where this computer sends its names and its traffic: DNS servers, name rules, proxies and the
/// scripts that choose one. Read-only, registry only: nothing is resolved and nothing is contacted.
/// </summary>
public sealed class NetworkConfigReader
{
    private const string Tcpip = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    private const string Tcpip6 = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";
    private const string Adapters =
        @"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";
    private const string DnsPolicy = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
    private const string LocalNameRules = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    private const string InternetSettings = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string InternetSettings32 =
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string InternetPolicy =
        @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string MachineEnvironment = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

    /// <summary>The copy Windows keeps of the settings of the default connection.</summary>
    private const string LegacyCopy = "SavedLegacySettings";
    private const string DefaultConnection = "DefaultConnectionSettings";
    private const string WinHttp = "WinHttpSettings";

    private const string User = "user";
    private const string Machine = "machine";
    private const string Policy = "policy";

    /// <summary>A value is text somebody else can choose, and a registry value can be a megabyte.</summary>
    internal const int MaxValueLength = 1024;

    private static readonly string[] ProxyVariables = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];

    private readonly RegistryKey _machine;
    private readonly RegistryKey _user;
    private readonly List<NetworkSetting> _settings = [];
    private int _unreadableSources;
    private int _unreadableItems;

    private NetworkConfigReader(RegistryKey machine, RegistryKey user)
    {
        _machine = machine;
        _user = user;
    }

    public static AcquisitionSnapshot<NetworkSetting> Read() => Read(Registry.LocalMachine, Registry.CurrentUser);

    internal static AcquisitionSnapshot<NetworkSetting> Read(RegistryKey machine, RegistryKey user)
    {
        var reader = new NetworkConfigReader(machine, user);
        reader.ReadAdapters(Tcpip, "DhcpNameServer", "IPv4");
        reader.ReadAdapters(Tcpip6, "Dhcpv6DNSServers", "IPv6");
        reader.In(machine, DnsPolicy, key =>
            reader.Add(NetworkSettingKind.PolicyDns, Policy, "*", Text(key, "NameServer"), key));
        reader.ReadNameRules(DnsPolicy + @"\DnsPolicyConfig", Policy);
        reader.ReadNameRules(LocalNameRules, Machine);
        reader.ReadInternetSettings(user, InternetSettings, User);
        reader.ReadInternetSettings(machine, InternetSettings, Machine);
        reader.ReadInternetSettings(machine, InternetSettings32, Machine);
        reader.ReadInternetSettings(user, InternetPolicy, Policy);
        reader.ReadInternetSettings(machine, InternetPolicy, Policy);
        reader.ReadVariables(user, "Environment", User);
        reader.ReadVariables(machine, MachineEnvironment, Machine);
        return new AcquisitionSnapshot<NetworkSetting>(
            // The same setting is often written in two places; the first one read names it.
            reader._settings.DistinctBy(s => (s.Kind, s.Scope, s.Subject, s.Value)).ToList(),
            reader._unreadableSources,
            reader._unreadableItems);
    }

    private void ReadAdapters(string root, string dhcpName, string family) => In(_machine, root, interfaces =>
    {
        foreach (var id in interfaces.GetSubKeyNames())
        {
            In(interfaces, id, adapter =>
            {
                var subject = $"{AdapterName(id)} ({family})";
                // What was typed wins over what the network handed out, so only the one in use is shown.
                var manual = FirstText(adapter, "ProfileNameServer", "NameServer");
                Add(
                    manual is null ? NetworkSettingKind.DhcpDns : NetworkSettingKind.ManualDns,
                    Machine,
                    subject,
                    Servers(manual ?? Text(adapter, dhcpName)) ?? Addresses(adapter.GetValue(dhcpName)),
                    adapter);
            });
        }
    });

    private string AdapterName(string id)
    {
        string? name = null;
        In(_machine, $@"{Adapters}\{id}\Connection", connection => name = Text(connection, "Name"));
        return Bounded(name ?? id);
    }

    private void ReadNameRules(string root, string scope) => In(_machine, root, rules =>
    {
        foreach (var id in rules.GetSubKeyNames())
        {
            In(rules, id, rule =>
            {
                var names = Text(rule, "Name");
                var servers = FirstText(rule, "GenericDNSServers", "DirectAccessDNSServers");
                if (names is not null)
                {
                    Add(NetworkSettingKind.NameRule, scope, names, Servers(servers) ?? "-", rule);
                }
            });
        }
    });

    private void ReadInternetSettings(RegistryKey hive, string path, string scope)
    {
        In(hive, path + @"\Connections", connections =>
        {
            foreach (var name in connections.GetValueNames().Where(name => name != LegacyCopy))
            {
                if (connections.GetValue(name) is not byte[] data
                    || !ProxyBlob.TryParse(data, withAutoConfig: name != WinHttp, out var blob))
                {
                    _unreadableItems++;
                    continue;
                }
                var subject = name == DefaultConnection || name == WinHttp ? "*" : name;
                Add(
                    name == WinHttp ? NetworkSettingKind.ServiceProxy : NetworkSettingKind.Proxy,
                    scope, subject, blob.Proxy, connections);
                Add(NetworkSettingKind.AutoConfig, scope, subject, blob.AutoConfig, connections);
            }
        });
        // Not only when there is no binary value: Windows also takes up what is written here alone, which
        // is how most software, wanted or not, sets a proxy.
        In(hive, path, settings =>
        {
            if (settings.GetValue("ProxyEnable") is int and not 0)
            {
                Add(NetworkSettingKind.Proxy, scope, "*", Text(settings, "ProxyServer"), settings);
            }
            Add(NetworkSettingKind.AutoConfig, scope, "*", Text(settings, "AutoConfigURL"), settings);
        });
    }

    private void ReadVariables(RegistryKey hive, string path, string scope) => In(hive, path, environment =>
    {
        foreach (var name in ProxyVariables)
        {
            Add(NetworkSettingKind.ProxyVariable, scope, name, Text(environment, name), environment);
        }
    });

    private void Add(NetworkSettingKind kind, string scope, string subject, string? value, RegistryKey key)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            _settings.Add(new NetworkSetting(
                kind,
                scope,
                Bounded(subject),
                Bounded(ProxyAddress.WithoutCredentials(value.Trim())),
                key.Name));
        }
    }

    /// <summary>A key that is not there says nothing. One that is refused is counted.</summary>
    private void In(RegistryKey parent, string path, Action<RegistryKey> read)
    {
        try
        {
            using var key = parent.OpenSubKey(path);
            if (key is not null)
            {
                read(key);
            }
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            _unreadableSources++;
        }
    }

    private static string? FirstText(RegistryKey key, params string[] names) =>
        names.Select(name => Text(key, name)).FirstOrDefault(value => value is not null);

    private static string? Text(RegistryKey key, string name)
    {
        var value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) switch
        {
            string text => text,
            string[] several => string.Join(", ", several.Where(text => text.Length > 0)),
            _ => null,
        };
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    /// <summary>The IPv6 servers a network hands out are kept as bytes, sixteen for each.</summary>
    private static string? Addresses(object? value) => value is byte[] { Length: > 0 } data && data.Length % 16 == 0
        ? string.Join(", ", data.Chunk(16).Select(address => new IPAddress(address)))
        : null;

    /// <summary>Windows separates servers with spaces, commas or semicolons, depending on who wrote them.</summary>
    private static string? Servers(string? value) => value is null
        ? null
        : string.Join(", ", value.Split([' ', ',', ';'], StringSplitOptions.RemoveEmptyEntries));

    private static string Bounded(string value) =>
        value.Length <= MaxValueLength ? value : value[..MaxValueLength] + " [truncated]";
}

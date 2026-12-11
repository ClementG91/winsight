using System.Globalization;
using System.Security;

using Microsoft.Win32;

using WinSight.Core;

namespace WinSight.NetConfig;

/// <summary>A way for somebody elsewhere to reach this computer.</summary>
public enum RemoteAccessKind
{
    /// <summary>Remote Desktop: a whole session, with the desktop.</summary>
    RemoteDesktop,

    /// <summary>Remote Assistance: somebody invited sees the screen, and may be given control.</summary>
    RemoteAssistance,

    /// <summary>Windows Remote Management (WinRM): commands and PowerShell from elsewhere.</summary>
    RemoteManagement,

    /// <summary>The OpenSSH server: a command line from elsewhere.</summary>
    SecureShell,
}

/// <summary>How one way in is set.</summary>
/// <param name="Kind">Which way in.</param>
/// <param name="Enabled">Whether it accepts somebody now, as far as its settings say.</param>
/// <param name="Settings">What decides how safe it is, by stable English names.</param>
/// <param name="Location">The registry key that decides whether it is on.</param>
public sealed record RemoteAccess(
    RemoteAccessKind Kind, bool Enabled, IReadOnlyDictionary<string, string> Settings, string Location);

/// <summary>
/// Reads how this computer can be reached from elsewhere: Remote Desktop, Remote Assistance, WinRM and
/// the OpenSSH server. Read-only: the registry, the members of the Remote Desktop group, and whether the
/// WinRM and OpenSSH services run now; nothing is started, changed or contacted.
/// </summary>
/// <remarks>
/// A policy wins over the local setting, as Windows applies it. Who may use Remote Desktop besides the
/// administrators (the members of its group) is read from the local account database, see
/// <see cref="RemoteDesktopUsers"/>. Whether WinRM and OpenSSH run now is asked of the service manager,
/// see <see cref="ServiceStatus"/>: a service started by hand answers as well as one started with
/// Windows, so its startup alone cannot say it is off. A running service still does not prove that
/// anyone can connect through the firewall.
/// </remarks>
public sealed class RemoteAccessReader
{
    private const string TerminalServer = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    private const string RdpListener = TerminalServer + @"\WinStations\RDP-Tcp";
    private const string TerminalPolicy = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    private const string Assistance = @"SYSTEM\CurrentControlSet\Control\Remote Assistance";
    private const string Services = @"SYSTEM\CurrentControlSet\Services";
    private const string WsManListeners = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener";
    private const string WinRmPolicy = @"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service";

    /// <summary>The port Remote Desktop listens on unless somebody changed it.</summary>
    internal const int DefaultRdpPort = 3389;

    private readonly RegistryKey _machine;
    private readonly Func<string, ServiceRunState> _serviceState;
    private readonly List<RemoteAccess> _access = [];
    private int _unreadable;

    private RemoteAccessReader(RegistryKey machine, Func<string, ServiceRunState> serviceState)
    {
        _machine = machine;
        _serviceState = serviceState;
    }

    public static AcquisitionSnapshot<RemoteAccess> Read() =>
        Read(Registry.LocalMachine, RemoteDesktopUsers.Read, ServiceStatus.Read);

    internal static AcquisitionSnapshot<RemoteAccess> Read(
        RegistryKey machine, Func<GroupMembership> remoteDesktopUsers, Func<string, ServiceRunState> serviceState)
    {
        var reader = new RemoteAccessReader(machine, serviceState);
        reader.ReadRemoteDesktop(remoteDesktopUsers());
        reader.ReadRemoteAssistance();
        reader.ReadRemoteManagement();
        reader.ReadSecureShell();
        return new AcquisitionSnapshot<RemoteAccess>(reader._access, reader._unreadable, 0);
    }

    private void ReadRemoteDesktop(GroupMembership users)
    {
        var server = Values(TerminalServer, "fDenyTSConnections");
        var listener = Values(RdpListener, "UserAuthentication", "PortNumber", "SecurityLayer");
        var policy = Values(TerminalPolicy, "fDenyTSConnections", "UserAuthentication", "Shadow", "SecurityLayer");

        // Windows ships with connections refused: no value at all is off.
        var enabled = (Number(policy, "fDenyTSConnections") ?? Number(server, "fDenyTSConnections")) == 0;
        // Required unless somebody turned it off: a missing value is what Windows ships with.
        var nla = Number(policy, "UserAuthentication") ?? Number(listener, "UserAuthentication");
        var settings = new Dictionary<string, string>
        {
            ["setBy"] = Number(policy, "fDenyTSConnections") is null ? "local" : "policy",
            ["nla"] = nla == 0 ? "not required" : "required",
            ["port"] = (Number(listener, "PortNumber") ?? DefaultRdpPort).ToString(CultureInfo.InvariantCulture),
        };
        if ((Number(policy, "SecurityLayer") ?? Number(listener, "SecurityLayer")) is { } layer)
        {
            settings["securityLayer"] = layer switch
            {
                0 => "RDP",
                1 => "negotiate",
                2 => "TLS",
                _ => layer.ToString(CultureInfo.InvariantCulture),
            };
        }
        if (Number(policy, "Shadow") is { } shadow)
        {
            settings["shadow"] = shadow switch
            {
                0 => "not allowed",
                1 => "control, with consent",
                2 => "control, without consent",
                3 => "view, with consent",
                4 => "view, without consent",
                _ => shadow.ToString(CultureInfo.InvariantCulture),
            };
        }
        AddUsers(settings, users);
        Add(RemoteAccessKind.RemoteDesktop, enabled, settings, TerminalServer);
    }

    /// <summary>
    /// Who may sign in besides the administrators: the members of the Remote Desktop Users group. A
    /// member that stands for every account, or for anyone, is named apart.
    /// </summary>
    private void AddUsers(Dictionary<string, string> settings, GroupMembership users)
    {
        if (users.Members is not { } members)
        {
            _unreadable++;
            settings["users"] = "not readable";
            return;
        }
        var names = members.Select(member => member.Name).Order(StringComparer.OrdinalIgnoreCase).ToList();
        settings["users"] = names.Count == 0 ? "none" : string.Join(", ", names);
        var broad = members.Where(member => IsBroad(member.Sid))
            .Select(member => member.Name)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (broad.Count > 0)
        {
            settings["broadGroup"] = string.Join(", ", broad);
        }
    }

    /// <summary>
    /// Everyone, Anonymous, Authenticated Users, Users and Guests, and in a domain (or on a computer
    /// outside one, where RID 513 is the local group "None" that holds every account) Domain Users and
    /// Domain Guests.
    /// </summary>
    internal static bool IsBroad(string sid)
    {
        if (sid is "S-1-1-0" or "S-1-5-7" or "S-1-5-11" or "S-1-5-32-545" or "S-1-5-32-546")
        {
            return true;
        }
        // S-1-5-21-<three numbers>-<RID>: an account of a domain or of this computer.
        var parts = sid.Split('-');
        return parts.Length == 8 && sid.StartsWith("S-1-5-21-", StringComparison.Ordinal)
            && parts[7] is "513" or "514";
    }

    private void ReadRemoteAssistance()
    {
        var local = Values(Assistance, "fAllowToGetHelp", "fAllowFullControl");
        var policy = Values(TerminalPolicy, "fAllowToGetHelp", "fAllowFullControl", "fAllowUnsolicited");
        var allowed = Number(policy, "fAllowToGetHelp") ?? Number(local, "fAllowToGetHelp");
        var control = Number(policy, "fAllowFullControl") ?? Number(local, "fAllowFullControl");
        var settings = new Dictionary<string, string>
        {
            ["setBy"] = Number(policy, "fAllowToGetHelp") is null ? "local" : "policy",
            ["control"] = control == 1 ? "allowed" : "view only",
        };
        if (Number(policy, "fAllowUnsolicited") == 1)
        {
            // Offered by a helper without an invitation: a company help desk sets it.
            settings["unsolicited"] = "allowed";
        }
        Add(RemoteAccessKind.RemoteAssistance, allowed == 1, settings, Assistance);
    }

    private void ReadRemoteManagement()
    {
        var startup = Startup("WinRM");
        var service = Running("WinRM", startup);
        var listeners = new List<string>();
        // Windows lets only administrators read the listeners. Without them the row says so itself,
        // rather than marking every ordinary run incomplete.
        var readable = TryIn(WsManListeners, key => listeners.AddRange(key.GetSubKeyNames()
            // Named "*+HTTP" or "*+HTTPS": the addresses, then the transport.
            .Select(name => name.Split('+') is [_, var transport] ? transport.ToUpperInvariant() : name)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.Ordinal)));
        var policy = Values(WinRmPolicy, "AllowUnencryptedTraffic", "AllowBasic");
        var settings = new Dictionary<string, string>
        {
            ["startup"] = startup,
            ["listeners"] = !readable ? "not readable without administrator rights"
                : listeners.Count == 0 ? "none"
                : string.Join(", ", listeners),
        };
        AddService(settings, service);
        if (Number(policy, "AllowUnencryptedTraffic") == 1)
        {
            settings["unencrypted"] = "allowed";
        }
        if (Number(policy, "AllowBasic") == 1)
        {
            settings["basic"] = "allowed";
        }
        // A listener answers while the service runs. Set to start with Windows counts as running; a
        // manual service whose state could not be read is counted as answering rather than called off.
        var answers = startup == "automatic" || service == ServiceRunState.Running
            || (startup == "manual" && service == ServiceRunState.Unknown);
        Add(RemoteAccessKind.RemoteManagement, listeners.Count > 0 && answers, settings, $@"{Services}\WinRM");
    }

    private void ReadSecureShell()
    {
        var startup = Startup("sshd");
        var service = Running("sshd", startup);
        var settings = new Dictionary<string, string> { ["startup"] = startup };
        AddService(settings, service);
        Add(
            RemoteAccessKind.SecureShell,
            startup == "automatic" || service == ServiceRunState.Running,
            settings,
            $@"{Services}\sshd");
    }

    /// <summary>Whether an installed service runs now. One that is not installed is not asked about.</summary>
    private ServiceRunState Running(string service, string startup) =>
        startup == "not installed" ? ServiceRunState.NotInstalled : _serviceState(service);

    private static void AddService(Dictionary<string, string> settings, ServiceRunState service)
    {
        var value = service switch
        {
            ServiceRunState.Running => "running",
            ServiceRunState.Stopped => "stopped",
            ServiceRunState.Unknown => "not readable",
            _ => null,
        };
        if (value is not null)
        {
            settings["service"] = value;
        }
    }

    /// <summary>How a service starts, from its own key: no question to the service manager.</summary>
    private string Startup(string service)
    {
        var values = Values($@"{Services}\{service}", "Start");
        if (values is null)
        {
            return "not installed";
        }
        return Number(values, "Start") switch
        {
            0 or 1 or 2 => "automatic",
            3 => "manual",
            4 => "disabled",
            _ => "unknown",
        };
    }

    private void Add(RemoteAccessKind kind, bool enabled, Dictionary<string, string> settings, string location) =>
        _access.Add(new RemoteAccess(kind, enabled, settings, $@"HKLM\{location}"));

    /// <summary>The values a key holds, or null when the key is not there.</summary>
    private Dictionary<string, object>? Values(string path, params string[] names)
    {
        Dictionary<string, object>? values = null;
        In(path, key =>
        {
            values = [];
            foreach (var name in names)
            {
                if (key.GetValue(name) is { } value)
                {
                    values[name] = value;
                }
            }
        });
        return values;
    }

    private static int? Number(Dictionary<string, object>? values, string name) =>
        values is not null && values.TryGetValue(name, out var value) && value is int number ? number : null;

    /// <summary>A key that is not there says nothing. One that is refused is counted.</summary>
    private void In(string path, Action<RegistryKey> read)
    {
        if (!TryIn(path, read))
        {
            _unreadable++;
        }
    }

    /// <summary>Reads a key when it is there; false when Windows refused it.</summary>
    private bool TryIn(string path, Action<RegistryKey> read)
    {
        try
        {
            using var key = _machine.OpenSubKey(path);
            if (key is not null)
            {
                read(key);
            }
            return true;
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }
}

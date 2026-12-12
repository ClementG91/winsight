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

/// <summary>Whether a way in is on now, as far as this computer says. Nobody tried to connect.</summary>
public enum RemoteAccessState
{
    /// <summary>Nothing answers: turned off, or its service is stopped or not installed.</summary>
    Off,

    /// <summary>Turned on; for a service, seen running (and with a listener, for WinRM).</summary>
    On,

    /// <summary>
    /// Not proven either way: something could not be read, or the service is starting, stopping or paused.
    /// </summary>
    Unknown,
}

/// <summary>What the settings of a service-based way in will do by themselves, whatever runs now.</summary>
public enum RemoteAccessSetup
{
    /// <summary>Cannot answer as it is set: not installed, disabled, or WinRM without a listener.</summary>
    Off,

    /// <summary>Answers once somebody or something starts its service.</summary>
    OnDemand,

    /// <summary>Starts with Windows.</summary>
    On,

    /// <summary>A setting that decides it could not be read.</summary>
    Unknown,
}

/// <summary>How one way in is set.</summary>
/// <param name="Kind">Which way in.</param>
/// <param name="State">Whether it is on now.</param>
/// <param name="Settings">What decides how safe it is, by stable English names.</param>
/// <param name="Location">The registry key that decides whether it is on.</param>
public sealed record RemoteAccess(
    RemoteAccessKind Kind, RemoteAccessState State, IReadOnlyDictionary<string, string> Settings, string Location)
{
    /// <summary>
    /// For WinRM and OpenSSH, what their settings will do. Null for Remote Desktop and Remote Assistance,
    /// whose <see cref="State"/> is itself a setting.
    /// </summary>
    public RemoteAccessSetup? Configured { get; init; }

    /// <summary>Whether everything this row says was read; false when Windows refused a part of it.</summary>
    public bool FullyRead { get; init; } = true;

    /// <summary>How many accounts the Remote Desktop Users group holds; null when not read or not asked.</summary>
    public int? UserCount { get; init; }

    /// <summary>How many of them stand for every account, or for anyone.</summary>
    public int? BroadGroupCount { get; init; }
}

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
/// Windows, so its startup alone says neither that it is on nor that it is off. What runs now and what
/// the settings will do are therefore two answers (<see cref="RemoteAccess.State"/> and
/// <see cref="RemoteAccess.Configured"/>). A running service still does not prove that anyone can connect
/// through the firewall: that is not measured.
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

    /// <summary>In place of a value Windows refused to show. Not the same as a value that is not set.</summary>
    private const string NotReadable = "not readable";

    private const string ListenersNotReadable = "not readable without administrator rights";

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
        var refusedBefore = _unreadable;
        var server = Values(TerminalServer, "fDenyTSConnections");
        var listener = Values(RdpListener, "UserAuthentication", "PortNumber", "SecurityLayer");
        var policy = Values(TerminalPolicy, "fDenyTSConnections", "UserAuthentication", "Shadow", "SecurityLayer");

        // Windows ships with connections refused: no value at all is off.
        var deny = Effective(policy, server, "fDenyTSConnections");
        // Required unless somebody turned it off: a missing value is what Windows ships with.
        var nla = Effective(policy, listener, "UserAuthentication");
        var settings = new Dictionary<string, string>
        {
            ["setBy"] = SetBy(policy, "fDenyTSConnections"),
            ["nla"] = !nla.Known ? NotReadable : nla.Value == 0 ? "not required" : "required",
            ["port"] = listener.Refused
                ? NotReadable
                : (Number(listener, "PortNumber") ?? DefaultRdpPort).ToString(CultureInfo.InvariantCulture),
        };
        if (Effective(policy, listener, "SecurityLayer").Value is { } layer)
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
        var broad = AddUsers(settings, users);
        Add(new RemoteAccess(
            RemoteAccessKind.RemoteDesktop,
            !deny.Known ? RemoteAccessState.Unknown : deny.Value == 0 ? RemoteAccessState.On : RemoteAccessState.Off,
            settings,
            TerminalServer)
        {
            FullyRead = _unreadable == refusedBefore,
            UserCount = users.Members?.Count,
            BroadGroupCount = broad,
        });
    }

    /// <summary>
    /// Who may sign in besides the administrators: the members of the Remote Desktop Users group. A
    /// member that stands for every account, or for anyone, is named apart.
    /// </summary>
    /// <returns>How many members stand for every account; null when the group could not be read.</returns>
    private int? AddUsers(Dictionary<string, string> settings, GroupMembership users)
    {
        if (users.Members is not { } members)
        {
            _unreadable++;
            settings["users"] = NotReadable;
            return null;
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
        return broad.Count;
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
        var refusedBefore = _unreadable;
        var local = Values(Assistance, "fAllowToGetHelp", "fAllowFullControl");
        var policy = Values(TerminalPolicy, "fAllowToGetHelp", "fAllowFullControl", "fAllowUnsolicited");
        var allowed = Effective(policy, local, "fAllowToGetHelp");
        var control = Effective(policy, local, "fAllowFullControl");
        var settings = new Dictionary<string, string>
        {
            ["setBy"] = SetBy(policy, "fAllowToGetHelp"),
            ["control"] = !control.Known ? NotReadable : control.Value == 1 ? "allowed" : "view only",
        };
        if (Number(policy, "fAllowUnsolicited") == 1)
        {
            // Offered by a helper without an invitation: a company help desk sets it.
            settings["unsolicited"] = "allowed";
        }
        Add(new RemoteAccess(
            RemoteAccessKind.RemoteAssistance,
            !allowed.Known ? RemoteAccessState.Unknown : allowed.Value == 1 ? RemoteAccessState.On : RemoteAccessState.Off,
            settings,
            Assistance)
        {
            FullyRead = _unreadable == refusedBefore,
        });
    }

    private void ReadRemoteManagement()
    {
        var refusedBefore = _unreadable;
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
            ["listeners"] = !readable ? ListenersNotReadable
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
        // Without a listener nothing can answer, whatever the service does. Listeners that could not be
        // read leave both answers open, unless the service alone settles them.
        var noListener = readable && listeners.Count == 0;
        var setup = Setup(startup, service);
        Add(new RemoteAccess(
            RemoteAccessKind.RemoteManagement,
            noListener ? RemoteAccessState.Off
                : !readable && service == ServiceRunState.Running ? RemoteAccessState.Unknown
                : StateOf(service),
            settings,
            $@"{Services}\WinRM")
        {
            Configured = noListener ? RemoteAccessSetup.Off
                : !readable && setup != RemoteAccessSetup.Off ? RemoteAccessSetup.Unknown
                : setup,
            FullyRead = readable && service != ServiceRunState.Unknown && _unreadable == refusedBefore,
        });
    }

    private void ReadSecureShell()
    {
        var refusedBefore = _unreadable;
        var startup = Startup("sshd");
        var service = Running("sshd", startup);
        var settings = new Dictionary<string, string> { ["startup"] = startup };
        AddService(settings, service);
        Add(new RemoteAccess(RemoteAccessKind.SecureShell, StateOf(service), settings, $@"{Services}\sshd")
        {
            Configured = Setup(startup, service),
            FullyRead = service != ServiceRunState.Unknown && _unreadable == refusedBefore,
        });
    }

    /// <summary>A service answers only while it runs: on its way there, or paused, it proves nothing.</summary>
    private static RemoteAccessState StateOf(ServiceRunState service) => service switch
    {
        ServiceRunState.Running => RemoteAccessState.On,
        ServiceRunState.Stopped or ServiceRunState.NotInstalled => RemoteAccessState.Off,
        _ => RemoteAccessState.Unknown,
    };

    /// <summary>What a service's startup will do by itself, whatever runs now.</summary>
    private static RemoteAccessSetup Setup(string startup, ServiceRunState service) => startup switch
    {
        "automatic" => RemoteAccessSetup.On,
        "manual" => RemoteAccessSetup.OnDemand,
        "disabled" or "not installed" => RemoteAccessSetup.Off,
        // Its key was refused, and the service manager knows no such service.
        NotReadable when service == ServiceRunState.NotInstalled => RemoteAccessSetup.Off,
        _ => RemoteAccessSetup.Unknown,
    };

    /// <summary>Whether an installed service runs now. One that is not installed is not asked about.</summary>
    private ServiceRunState Running(string service, string startup) =>
        startup == "not installed" ? ServiceRunState.NotInstalled : _serviceState(service);

    private static void AddService(Dictionary<string, string> settings, ServiceRunState service)
    {
        var value = service switch
        {
            ServiceRunState.Running => "running",
            ServiceRunState.Stopped => "stopped",
            ServiceRunState.Changing => "changing",
            ServiceRunState.Paused => "paused",
            ServiceRunState.Unknown => NotReadable,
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
        if (values.Refused)
        {
            return NotReadable;
        }
        if (values.Found is null)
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

    private void Add(RemoteAccess access) =>
        _access.Add(access with { Location = $@"HKLM\{access.Location}" });

    /// <summary>What a key holds: null when it is not there, and <c>Refused</c> when Windows said no.</summary>
    private sealed record KeyValues(Dictionary<string, object>? Found, bool Refused);

    private KeyValues Values(string path, params string[] names)
    {
        Dictionary<string, object>? values = null;
        var read = In(path, key =>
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
        return new KeyValues(values, Refused: !read);
    }

    private static int? Number(KeyValues values, string name) =>
        values.Found is { } found && found.TryGetValue(name, out var value) && value is int number ? number : null;

    /// <summary>
    /// The value Windows applies: the policy's, or the local one without a policy. Not known when the key
    /// that decides was refused, which is not the same as a value nobody set.
    /// </summary>
    private static (bool Known, int? Value) Effective(KeyValues policy, KeyValues local, string name) =>
        policy.Refused ? (false, null)
        : Number(policy, name) is { } set ? (true, set)
        : local.Refused ? (false, null)
        : (true, Number(local, name));

    private static string SetBy(KeyValues policy, string name) =>
        policy.Refused ? NotReadable : Number(policy, name) is null ? "local" : "policy";

    /// <summary>A key that is not there says nothing. One that is refused is counted, and false.</summary>
    private bool In(string path, Action<RegistryKey> read)
    {
        if (TryIn(path, read))
        {
            return true;
        }
        _unreadable++;
        return false;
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

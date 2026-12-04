using Microsoft.Win32;

namespace WinSight.Persistence;

/// <summary>Opens the root of a hive in a view. Replaced in tests by a folder of a test key.</summary>
internal delegate RegistryKey RegistryRootOpener(RegistryHive hive, RegistryView view);

/// <summary>
/// What the surfaces below share: an injectable registry, and a count of the keys Windows refused.
/// </summary>
/// <remarks>
/// A key that is absent says nothing; a key that is refused is counted, so the scan says it is
/// incomplete instead of looking clean.
/// </remarks>
public abstract class RegistrySurfaceEnumerator : IAutostartEnumerator
{
    private readonly RegistryRootOpener _open;
    private int _unreadable;

    private protected RegistrySurfaceEnumerator(RegistryRootOpener? open) =>
        _open = open ?? RegistryKey.OpenBaseKey;

    public abstract string Surface { get; }

    public bool CanConfirmAbsence => true;

    public int UnreadableLocations => _unreadable;

    public virtual IReadOnlyList<PersistenceWatchTarget> WatchTargets => [];

    public IEnumerable<RawAutostart> Enumerate()
    {
        _unreadable = 0;
        var entries = new List<RawAutostart>();
        Read(entries);
        return entries;
    }

    private protected abstract void Read(List<RawAutostart> entries);

    /// <summary>Runs <paramref name="read"/> on a key when it exists; a refusal is counted.</summary>
    private protected void In(RegistryHive hive, RegistryView view, string path, Action<RegistryKey> read)
    {
        try
        {
            using var root = _open(hive, view);
            using var key = root.OpenSubKey(path);
            if (key is not null)
            {
                read(key);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException
                                     or System.Security.SecurityException
                                     or IOException)
        {
            _unreadable++;
        }
    }

    /// <summary>The same, for a key below one already open.</summary>
    private protected void In(RegistryKey parent, string path, Action<RegistryKey> read)
    {
        try
        {
            using var key = parent.OpenSubKey(path);
            if (key is not null)
            {
                read(key);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException
                                     or System.Security.SecurityException
                                     or IOException)
        {
            _unreadable++;
        }
    }

    private protected void CountUnreadable() => _unreadable++;

    private protected static string? Text(RegistryKey key, string? name) =>
        key.GetValue(name) is string value && value.Trim().Length > 0 ? value.Trim() : null;

    private protected static string Where(RegistryHive hive, RegistryView view, string path) =>
        $"{(hive == RegistryHive.CurrentUser ? "HKCU" : "HKLM")}\\{RegistryViews.Describe(path, view)}";

    private protected static PersistenceWatchTarget Watch(
        RegistryHive hive, RegistryView view, string path, bool subtree = false) =>
        PersistenceWatchTarget.Registry(hive, view, path, subtree);
}

/// <summary>
/// <c>UserInitMprLogonScript</c>, a command the logon process runs for this user at every sign-in
/// (MITRE T1037.001). Windows never sets it, and it needs no elevation.
/// </summary>
public sealed class LogonScriptEnumerator : RegistrySurfaceEnumerator
{
    private const string Path = "Environment";
    private const string Value = "UserInitMprLogonScript";

    public LogonScriptEnumerator()
        : this(null)
    {
    }

    internal LogonScriptEnumerator(RegistryRootOpener? open)
        : base(open)
    {
    }

    public override string Surface => "Logon script";

    public override IReadOnlyList<PersistenceWatchTarget> WatchTargets { get; } =
        [Watch(RegistryHive.CurrentUser, RegistryView.Registry64, Path)];

    private protected override void Read(List<RawAutostart> entries) =>
        In(RegistryHive.CurrentUser, RegistryView.Registry64, Path, key =>
        {
            if (Text(key, Value) is { } command)
            {
                entries.Add(new RawAutostart(
                    AutostartVector.LogonScript, Value, $"HKCU\\{Path} [{Value}]", command));
            }
        });
}

/// <summary>
/// The command <c>cmd.exe</c> runs every time it starts, before anything else (MITRE T1546).
/// Every batch file, installer and build script starts one, so it runs often and unnoticed.
/// </summary>
public sealed class CommandProcessorAutoRunEnumerator : RegistrySurfaceEnumerator
{
    private const string Path = @"SOFTWARE\Microsoft\Command Processor";
    private const string Value = "AutoRun";

    private static readonly (RegistryHive Hive, RegistryView View)[] Places =
    [
        (RegistryHive.LocalMachine, RegistryView.Registry64),
        // A 32-bit cmd.exe reads the WOW6432Node twin.
        (RegistryHive.LocalMachine, RegistryView.Registry32),
        (RegistryHive.CurrentUser, RegistryView.Registry64),
    ];

    public CommandProcessorAutoRunEnumerator()
        : this(null)
    {
    }

    internal CommandProcessorAutoRunEnumerator(RegistryRootOpener? open)
        : base(open)
    {
    }

    public override string Surface => "Command Processor AutoRun";

    public override IReadOnlyList<PersistenceWatchTarget> WatchTargets { get; } =
        [.. Places.Select(place => Watch(place.Hive, place.View, Path))];

    private protected override void Read(List<RawAutostart> entries)
    {
        foreach (var (hive, view) in Places)
        {
            In(hive, view, Path, key =>
            {
                if (Text(key, Value) is { } command)
                {
                    entries.Add(new RawAutostart(
                        AutostartVector.CommandProcessorAutoRun, Value, $"{Where(hive, view, Path)} [{Value}]", command,
                        Loader: RawAutostart.LoaderFor(view)));
                }
            });
        }
    }
}

/// <summary>
/// Scripts Group Policy runs at startup and shutdown of the computer, and at sign-in and sign-out of
/// the user (MITRE T1037). Windows keeps what each policy asked for here, local policy included.
/// </summary>
public sealed class GroupPolicyScriptEnumerator : RegistrySurfaceEnumerator
{
    private const string Path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts";

    private static readonly (RegistryHive Hive, string[] Kinds)[] Places =
    [
        (RegistryHive.LocalMachine, ["Startup", "Shutdown"]),
        (RegistryHive.CurrentUser, ["Logon", "Logoff"]),
    ];

    public GroupPolicyScriptEnumerator()
        : this(null)
    {
    }

    internal GroupPolicyScriptEnumerator(RegistryRootOpener? open)
        : base(open)
    {
    }

    public override string Surface => "Group Policy scripts";

    public override IReadOnlyList<PersistenceWatchTarget> WatchTargets { get; } =
        [.. Places.Select(place => Watch(place.Hive, RegistryView.Registry64, Path, subtree: true))];

    private protected override void Read(List<RawAutostart> entries)
    {
        foreach (var (hive, kinds) in Places)
        {
            foreach (var kind in kinds)
            {
                var kindPath = $@"{Path}\{kind}";
                In(hive, RegistryView.Registry64, kindPath, policies =>
                {
                    foreach (var policy in policies.GetSubKeyNames())
                    {
                        In(policies, policy, scripts =>
                        {
                            var folder = Text(scripts, "FileSysPath");
                            foreach (var index in scripts.GetSubKeyNames())
                            {
                                In(scripts, index, script =>
                                {
                                    if (Text(script, "Script") is { } file)
                                    {
                                        entries.Add(new RawAutostart(
                                            AutostartVector.GroupPolicyScript,
                                            $"{kind}\\{policy}\\{index}",
                                            $"{Where(hive, RegistryView.Registry64, kindPath)}\\{policy}\\{index}",
                                            Command(folder, kind, file, Text(script, "Parameters"))));
                                    }
                                });
                            }
                        });
                    }
                });
            }
        }
    }

    /// <summary>A script named without a folder is in the policy's own <c>Scripts\&lt;kind&gt;</c> folder.</summary>
    internal static string Command(string? policyFolder, string kind, string script, string? parameters)
    {
        // A script named with its own folder keeps it: Combine returns a rooted last part as it is.
        var path = policyFolder is null ? script : System.IO.Path.Combine(policyFolder, "Scripts", kind, script);
        return string.IsNullOrWhiteSpace(parameters) ? $"\"{path}\"" : $"\"{path}\" {parameters}";
    }
}

/// <summary>
/// The add-ins Office loads into Word, Excel, Outlook and the others (MITRE T1137.006), and the
/// <c>Office test</c> key whose DLL every Office application loads at start (MITRE T1137.002).
/// </summary>
/// <remarks>
/// A COM add-in is named by a ProgID, followed to its class and the DLL that serves it. A VSTO add-in
/// is named by a manifest, which carries no Authenticode signature: the assembly beside it is what is
/// checked, and the manifest only when there is none.
/// </remarks>
public sealed class OfficeAddinEnumerator : RegistrySurfaceEnumerator
{
    private const string Office = @"SOFTWARE\Microsoft\Office";
    private const string ClickToRun = @"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Microsoft\Office";
    private const string TestPath = @"SOFTWARE\Microsoft\Office test\Special\Perf";
    private const string Classes = @"SOFTWARE\Classes";
    private const string ClickToRunClasses = @"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Classes";

    internal static readonly string[] Applications =
        ["Word", "Excel", "PowerPoint", "Outlook", "Access", "MS Project", "Visio", "OneNote", "Publisher"];

    private static readonly (RegistryHive Hive, RegistryView View, string Root)[] Places =
    [
        (RegistryHive.CurrentUser, RegistryView.Registry64, Office),
        (RegistryHive.LocalMachine, RegistryView.Registry64, Office),
        (RegistryHive.LocalMachine, RegistryView.Registry32, Office),
        // Click-to-Run Office keeps the add-ins of the machine in its own virtual registry.
        (RegistryHive.LocalMachine, RegistryView.Registry64, ClickToRun),
    ];

    private readonly Func<string, RegistryView, (bool Read, string? Server)> _resolveClass;

    public OfficeAddinEnumerator()
        : this(null, null)
    {
    }

    internal OfficeAddinEnumerator(
        RegistryRootOpener? open, Func<string, RegistryView, (bool Read, string? Server)>? resolveClass)
        : base(open) =>
        _resolveClass = resolveClass ?? ((clsid, view) =>
            (ClsidResolver.TryResolveInprocServer(clsid, view, out var server), server));

    public override string Surface => "Office add-ins";

    public override IReadOnlyList<PersistenceWatchTarget> WatchTargets { get; } =
    [
        .. Places.Select(place => Watch(place.Hive, place.View, place.Root, subtree: true)),
        Watch(RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Office test", subtree: true),
        Watch(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Office test", subtree: true),
    ];

    private protected override void Read(List<RawAutostart> entries)
    {
        foreach (var (hive, view, root) in Places)
        {
            foreach (var application in Applications)
            {
                var path = $@"{root}\{application}\Addins";
                In(hive, view, path, addins =>
                {
                    foreach (var progId in addins.GetSubKeyNames())
                    {
                        In(addins, progId, addin =>
                        {
                            // 0 and 1: present but never loaded. Every other value loads it at some point.
                            if (addin.GetValue("LoadBehavior") is int behavior and > 1
                                && Server(hive, view, root, progId, Text(addin, "Manifest")) is { } command)
                            {
                                entries.Add(new RawAutostart(
                                    AutostartVector.OfficeAddin, $"{application}\\{progId}",
                                    $"{Where(hive, view, path)}\\{progId}", command,
                                    Loader: RawAutostart.LoaderFor(view)));
                            }
                        });
                    }
                });
            }
        }
        foreach (var (hive, view) in new[]
        {
            (RegistryHive.CurrentUser, RegistryView.Registry64),
            (RegistryHive.LocalMachine, RegistryView.Registry64),
            (RegistryHive.LocalMachine, RegistryView.Registry32),
        })
        {
            In(hive, view, TestPath, key =>
            {
                if (Text(key, null) is { } dll)
                {
                    entries.Add(new RawAutostart(
                        AutostartVector.OfficeTest, "Perf", $"{Where(hive, view, TestPath)} [(Default)]", dll,
                        Loader: RawAutostart.LoaderFor(view)));
                }
            });
        }
    }

    private string? Server(RegistryHive hive, RegistryView view, string root, string progId, string? manifest)
    {
        if (manifest is not null)
        {
            return VstoAssembly(manifest);
        }
        // Where COM looks for the class of a ProgID, in order: the user's registration first, and
        // for Click-to-Run Office its own virtual registry before the machine's.
        (RegistryHive Hive, string Classes)[] places = root == ClickToRun
            ? [(RegistryHive.LocalMachine, ClickToRunClasses), (RegistryHive.LocalMachine, Classes)]
            : hive == RegistryHive.CurrentUser
                ? [(RegistryHive.CurrentUser, Classes), (RegistryHive.LocalMachine, Classes)]
                : [(RegistryHive.LocalMachine, Classes)];
        foreach (var (classesHive, classes) in places)
        {
            if (ClassOf(classesHive, view, classes, progId) is not { } clsid)
            {
                continue;
            }
            string? own = null;
            if (classes == ClickToRunClasses)
            {
                // Click-to-Run registers the class beside the ProgID, where ordinary resolution never looks.
                In(classesHive, view, $@"{classes}\CLSID\{clsid}\InprocServer32", key => own = Text(key, null));
            }
            return own ?? Resolve(clsid, view) ?? progId;
        }
        // Registered without a class Windows can find: shown, and unverified.
        return progId;
    }

    /// <summary>The class a ProgID names, directly or through its <c>CurVer</c>, as COM follows it.</summary>
    private string? ClassOf(RegistryHive hive, RegistryView view, string classes, string progId)
    {
        string? clsid = null;
        string? current = null;
        In(hive, view, $@"{classes}\{progId}", key =>
        {
            In(key, "CLSID", value => clsid = Text(value, null));
            In(key, "CurVer", value => current = Text(value, null));
        });
        if (clsid is null && current is not null && !current.Contains('\\', StringComparison.Ordinal))
        {
            In(hive, view, $@"{classes}\{current}\CLSID", value => clsid = Text(value, null));
        }
        // A class is a key name: one that would reach elsewhere is not followed.
        return clsid is not null && !clsid.Contains('\\', StringComparison.Ordinal) ? clsid : null;
    }

    private string? Resolve(string clsid, RegistryView view)
    {
        var (read, server) = _resolveClass(clsid, view);
        if (!read)
        {
            CountUnreadable();
        }
        return server;
    }

    /// <summary>
    /// The file a VSTO manifest stands for: <c>file:///C:/x/AddIn.vsto|vstolocal</c> is checked as
    /// <c>C:\x\AddIn.dll</c> when that file exists, and as the manifest otherwise.
    /// </summary>
    internal static string VstoAssembly(string manifest)
    {
        var path = manifest.Split('|')[0].Trim();
        if (Uri.TryCreate(path, UriKind.Absolute, out var uri) && uri.IsFile)
        {
            path = uri.LocalPath;
        }
        // Only a local file is looked at: FileExists accepts nothing else, so a manifest on a share,
        // or spelled as a device path, is named and never opened.
        if (System.IO.Path.IsPathFullyQualified(path))
        {
            var assembly = System.IO.Path.ChangeExtension(path, ".dll");
            try
            {
                if (WinSight.Core.AutomaticFileAccess.FileExists(assembly))
                {
                    return assembly;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Checked as the manifest.
            }
        }
        return path;
    }
}

/// <summary>
/// Network providers: DLLs Windows hands the password to at every sign-in, so that they can connect
/// network drives (MITRE T1556.008). A rogue one keeps every password typed.
/// </summary>
public sealed class NetworkProviderEnumerator : RegistrySurfaceEnumerator
{
    private const string Order = @"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order";
    private const string Services = @"SYSTEM\CurrentControlSet\Services";

    private static readonly char[] Separators = [','];

    public NetworkProviderEnumerator()
        : this(null)
    {
    }

    internal NetworkProviderEnumerator(RegistryRootOpener? open)
        : base(open)
    {
    }

    public override string Surface => "Network providers";

    public override IReadOnlyList<PersistenceWatchTarget> WatchTargets { get; } =
        [Watch(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Control\NetworkProvider", subtree: true)];

    private protected override void Read(List<RawAutostart> entries)
    {
        var providers = new List<string>();
        In(RegistryHive.LocalMachine, RegistryView.Registry64, Order, key =>
            providers.AddRange((Text(key, "ProviderOrder") ?? string.Empty)
                .Split(Separators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)));
        // A name is a key below Services: one that would reach elsewhere is not followed.
        foreach (var provider in providers.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (provider.Contains('\\', StringComparison.Ordinal))
            {
                CountUnreadable();
                continue;
            }
            var path = $@"{Services}\{provider}\NetworkProvider";
            In(RegistryHive.LocalMachine, RegistryView.Registry64, path, key =>
            {
                if (key.GetValue("ProviderPath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string dll
                    && dll.Trim().Length > 0)
                {
                    entries.Add(new RawAutostart(
                        AutostartVector.NetworkProvider, provider, $"HKLM\\{path} [ProviderPath]", dll.Trim()));
                }
            });
        }
    }
}

/// <summary>
/// Audio and video codecs Windows loads into any program that plays or records sound or video
/// (<c>Drivers32</c>). Windows lists its own here; another one is code loaded into many processes.
/// </summary>
public sealed class MultimediaDriverEnumerator : RegistrySurfaceEnumerator
{
    private const string Path = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32";

    public MultimediaDriverEnumerator()
        : this(null)
    {
    }

    internal MultimediaDriverEnumerator(RegistryRootOpener? open)
        : base(open)
    {
    }

    public override string Surface => "Multimedia drivers";

    public override IReadOnlyList<PersistenceWatchTarget> WatchTargets { get; } =
    [
        Watch(RegistryHive.LocalMachine, RegistryView.Registry64, Path),
        Watch(RegistryHive.LocalMachine, RegistryView.Registry32, Path),
    ];

    private protected override void Read(List<RawAutostart> entries)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            In(RegistryHive.LocalMachine, view, Path, key =>
            {
                foreach (var name in key.GetValueNames().Where(name => name.Length > 0))
                {
                    if (Text(key, name) is { } driver)
                    {
                        entries.Add(new RawAutostart(
                            AutostartVector.MultimediaDriver, name, $"{Where(RegistryHive.LocalMachine, view, Path)} [{name}]",
                            driver, Loader: RawAutostart.LoaderFor(view)));
                    }
                }
            });
        }
    }
}

/// <summary>
/// <c>SharedTaskScheduler</c>: COM classes Explorer loads when it starts. Modern Windows leaves it
/// empty, so an entry is somebody's code loaded into Explorer.
/// </summary>
public sealed class SharedTaskSchedulerEnumerator : RegistrySurfaceEnumerator
{
    private const string Path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler";

    private readonly Func<string, RegistryView, (bool Read, string? Server)> _resolveClass;

    public SharedTaskSchedulerEnumerator()
        : this(null, null)
    {
    }

    internal SharedTaskSchedulerEnumerator(
        RegistryRootOpener? open, Func<string, RegistryView, (bool Read, string? Server)>? resolveClass)
        : base(open) =>
        _resolveClass = resolveClass ?? ((clsid, view) =>
            (ClsidResolver.TryResolveInprocServer(clsid, view, out var server), server));

    public override string Surface => "Shared task scheduler";

    public override IReadOnlyList<PersistenceWatchTarget> WatchTargets { get; } =
    [
        Watch(RegistryHive.LocalMachine, RegistryView.Registry64, Path),
        Watch(RegistryHive.LocalMachine, RegistryView.Registry32, Path),
    ];

    private protected override void Read(List<RawAutostart> entries)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            In(RegistryHive.LocalMachine, view, Path, key =>
            {
                foreach (var clsid in key.GetValueNames().Where(name => name.Length > 0))
                {
                    var (read, server) = _resolveClass(clsid, view);
                    if (!read)
                    {
                        CountUnreadable();
                        continue;
                    }
                    entries.Add(new RawAutostart(
                        AutostartVector.SharedTaskScheduler, clsid, $"{Where(RegistryHive.LocalMachine, view, Path)} [{clsid}]",
                        server ?? clsid, Loader: RawAutostart.LoaderFor(view)));
                }
            });
        }
    }
}

/// <summary>
/// The program Remote Desktop starts instead of the desktop for whoever connects. Set for a kiosk,
/// and otherwise a way to run something in every remote session.
/// </summary>
public sealed class RemoteDesktopProgramEnumerator : RegistrySurfaceEnumerator
{
    private const string Listener = @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
    private const string Policy = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    private const string Value = "InitialProgram";

    private static readonly (RegistryHive Hive, string Path)[] Places =
    [
        (RegistryHive.LocalMachine, Listener),
        (RegistryHive.LocalMachine, Policy),
        (RegistryHive.CurrentUser, Policy),
    ];

    public RemoteDesktopProgramEnumerator()
        : this(null)
    {
    }

    internal RemoteDesktopProgramEnumerator(RegistryRootOpener? open)
        : base(open)
    {
    }

    public override string Surface => "Remote Desktop initial program";

    public override IReadOnlyList<PersistenceWatchTarget> WatchTargets { get; } =
        [.. Places.Select(place => Watch(place.Hive, RegistryView.Registry64, place.Path))];

    private protected override void Read(List<RawAutostart> entries)
    {
        foreach (var (hive, path) in Places)
        {
            In(hive, RegistryView.Registry64, path, key =>
            {
                if (Text(key, Value) is { } command)
                {
                    entries.Add(new RawAutostart(
                        AutostartVector.RemoteDesktopProgram, Value, $"{Where(hive, RegistryView.Registry64, path)} [{Value}]",
                        command));
                }
            });
        }
    }
}

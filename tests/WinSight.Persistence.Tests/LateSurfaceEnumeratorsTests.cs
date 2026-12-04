using Microsoft.Win32;

using WinSight.Persistence;
using Xunit;

namespace WinSight.Persistence.Tests;

/// <summary>
/// The nine surfaces added in lot E: logon scripts, cmd AutoRun, Group Policy scripts, Office
/// add-ins and <c>Office test</c>, network providers, multimedia drivers, SharedTaskScheduler and
/// the Remote Desktop initial program.
/// </summary>
/// <remarks>
/// Each enumerator reads its hives through a root opener, so these tests point HKLM 64-bit,
/// HKLM 32-bit and HKCU at three folders of one test key under HKCU, removed afterwards. Nothing
/// outside that key is written.
/// </remarks>
public sealed class LateSurfaceEnumeratorsTests : IDisposable
{
    private readonly string _root = $@"Software\WinSight.Tests\{Guid.NewGuid():N}";
    private readonly List<string> _files = [];

    public void Dispose()
    {
        Registry.CurrentUser.DeleteSubKeyTree(_root, throwOnMissingSubKey: false);
        foreach (var file in _files)
        {
            File.Delete(file);
        }
    }

    private RegistryKey Open(RegistryHive hive, RegistryView view) =>
        Registry.CurrentUser.CreateSubKey($@"{_root}\{Folder(hive, view)}");

    private static string Folder(RegistryHive hive, RegistryView view) =>
        hive == RegistryHive.CurrentUser ? "HKCU" : view == RegistryView.Registry32 ? "HKLM32" : "HKLM64";

    private void Set(RegistryHive hive, RegistryView view, string path, string? name, object value)
    {
        using var key = Registry.CurrentUser.CreateSubKey($@"{_root}\{Folder(hive, view)}\{path}");
        key.SetValue(name, value);
    }

    private void Set(RegistryHive hive, string path, string? name, object value) =>
        Set(hive, RegistryView.Registry64, path, name, value);

    private static RegistryKey Refuse(RegistryHive hive, RegistryView view) =>
        throw new UnauthorizedAccessException();

    private static (bool, string?) Resolve(string clsid, RegistryView view) =>
        (true, $@"C:\Servers\{clsid}-{(view == RegistryView.Registry32 ? 32 : 64)}.dll");

    [Fact]
    public void ALogonScriptIsFound()
    {
        Set(RegistryHive.CurrentUser, "Environment", "UserInitMprLogonScript", @"C:\Users\Public\l.cmd");

        var entry = Assert.Single(new LogonScriptEnumerator(Open).Enumerate());

        Assert.Equal(AutostartVector.LogonScript, entry.Vector);
        Assert.Equal(@"C:\Users\Public\l.cmd", entry.Command);
        Assert.Equal(@"HKCU\Environment [UserInitMprLogonScript]", entry.Location);
    }

    [Fact]
    public void AnEnvironmentWithoutALogonScriptHasNone()
    {
        Set(RegistryHive.CurrentUser, "Environment", "TEMP", @"C:\Temp");
        Set(RegistryHive.CurrentUser, "Environment", "UserInitMprLogonScript", "   ");

        Assert.Empty(new LogonScriptEnumerator(Open).Enumerate());
    }

    [Fact]
    public void CmdAutoRunIsFoundInEveryPlaceCmdReads()
    {
        const string Path = @"SOFTWARE\Microsoft\Command Processor";
        Set(RegistryHive.LocalMachine, RegistryView.Registry64, Path, "AutoRun", "a64.cmd");
        Set(RegistryHive.LocalMachine, RegistryView.Registry32, Path, "AutoRun", "a32.cmd");
        Set(RegistryHive.CurrentUser, RegistryView.Registry64, Path, "AutoRun", "user.cmd");

        var entries = new CommandProcessorAutoRunEnumerator(Open).Enumerate().ToList();

        Assert.Equal(["a64.cmd", "a32.cmd", "user.cmd"], entries.Select(e => e.Command));
        Assert.All(entries, e => Assert.Equal(AutostartVector.CommandProcessorAutoRun, e.Vector));
        Assert.Equal(LoaderContext.Wow64Process, entries[1].Loader);
        Assert.Null(entries[0].Loader);
        Assert.Contains("WOW6432Node", entries[1].Location, StringComparison.Ordinal);
        Assert.StartsWith("HKCU", entries[2].Location, StringComparison.Ordinal);
    }

    [Fact]
    public void GroupPolicyScriptsAreFoundForTheMachineAndTheUser()
    {
        const string Scripts = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts";
        Set(RegistryHive.LocalMachine, $@"{Scripts}\Startup\0", "FileSysPath", @"C:\Windows\System32\GroupPolicy\Machine");
        Set(RegistryHive.LocalMachine, $@"{Scripts}\Startup\0\0", "Script", "start.ps1");
        Set(RegistryHive.LocalMachine, $@"{Scripts}\Startup\0\0", "Parameters", "-Quiet");
        Set(RegistryHive.CurrentUser, $@"{Scripts}\Logon\0\0", "Script", @"\\server\share\logon.bat");
        // A user's own logon script is in HKCU: one written under HKLM\Logon is not where Windows reads it.
        Set(RegistryHive.LocalMachine, $@"{Scripts}\Logon\0\0", "Script", "ignored.bat");

        var entries = new GroupPolicyScriptEnumerator(Open).Enumerate().ToList();

        Assert.Equal(2, entries.Count);
        Assert.Equal(@"""C:\Windows\System32\GroupPolicy\Machine\Scripts\Startup\start.ps1"" -Quiet", entries[0].Command);
        Assert.Equal(@"Startup\0\0", entries[0].Name);
        Assert.Equal(@"""\\server\share\logon.bat""", entries[1].Command);
        Assert.All(entries, e => Assert.Equal(AutostartVector.GroupPolicyScript, e.Vector));
    }

    [Theory]
    [InlineData(RegistryHive.CurrentUser, "Logoff")]
    [InlineData(RegistryHive.LocalMachine, "Shutdown")]
    public void TheClosingScriptsAreFoundToo(RegistryHive hive, string kind)
    {
        Set(hive, $@"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\{kind}\0\0", "Script", @"C:\x.bat");

        var entry = Assert.Single(new GroupPolicyScriptEnumerator(Open).Enumerate());

        Assert.StartsWith(kind, entry.Name, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "Logon", "s.bat", null, @"""s.bat""")]
    [InlineData(@"C:\P", "Logoff", "s.bat", " ", @"""C:\P\Scripts\Logoff\s.bat""")]
    [InlineData(@"C:\P", "Logon", @"D:\x.bat", "/a", @"""D:\x.bat"" /a")]
    public void AGroupPolicyScriptCommandNamesTheFileThatRuns(
        string? folder, string kind, string script, string? parameters, string expected) =>
        Assert.Equal(expected, GroupPolicyScriptEnumerator.Command(folder, kind, script, parameters));

    [Fact]
    public void AnOfficeComAddinThatLoadsIsFollowedToItsServer()
    {
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Word\Addins\Evil.Connect", "LoadBehavior", 3);
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Classes\Evil.Connect\CLSID", null, "{11111111-0000-0000-0000-000000000001}");
        // Present but never loaded: not an autostart.
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Excel\Addins\Dormant.Connect", "LoadBehavior", 0);
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Excel\Addins\OnDemand.Connect", "LoadBehavior", 1);

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, Resolve).Enumerate());

        Assert.Equal(AutostartVector.OfficeAddin, entry.Vector);
        Assert.Equal(@"Word\Evil.Connect", entry.Name);
        Assert.Equal(@"C:\Servers\{11111111-0000-0000-0000-000000000001}-64.dll", entry.Command);
    }

    [Fact]
    public void AnOfficeAddinOfTheMachineUsesTheMachineClassesAndItsOwnView()
    {
        Set(RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\Microsoft\Office\Outlook\Addins\Corp.Addin", "LoadBehavior", 16);
        Set(RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\Classes\Corp.Addin\CLSID", null, "{2}");
        // The user's registration of the same ProgID does not decide a machine add-in.
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Classes\Corp.Addin\CLSID", null, "{user}");

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, Resolve).Enumerate());

        Assert.Equal(@"C:\Servers\{2}-32.dll", entry.Command);
        Assert.Equal(LoaderContext.Wow64Process, entry.Loader);
    }

    /// <summary>Teams registers its Outlook add-in this way: the ProgID points at a versioned one.</summary>
    [Fact]
    public void AnOfficeAddinNamedThroughCurVerIsFollowed()
    {
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Outlook\Addins\Teams.FastConnect", "LoadBehavior", 3);
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Classes\Teams.FastConnect\CurVer", null, "Teams.FastConnect.1");
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Classes\Teams.FastConnect.1\CLSID", null, "{6}");

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, Resolve).Enumerate());

        Assert.Equal(@"C:\Servers\{6}-64.dll", entry.Command);
    }

    /// <summary>Click-to-Run Office keeps its add-ins' classes in its own virtual registry.</summary>
    [Fact]
    public void AClickToRunAddinIsResolvedInTheClickToRunClasses()
    {
        const string C2R = @"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software";
        Set(RegistryHive.LocalMachine, $@"{C2R}\Microsoft\Office\Outlook\Addins\Osc.Connect", "LoadBehavior", 3);
        Set(RegistryHive.LocalMachine, $@"{C2R}\Classes\Osc.Connect\CLSID", null, "{7}");
        Set(RegistryHive.LocalMachine, $@"{C2R}\Classes\CLSID\{{7}}\InprocServer32", null, @"C:\Office\SOCIALCONNECTOR.DLL");
        var asked = false;

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, (_, _) => { asked = true; return (true, null); }).Enumerate());

        Assert.Equal(@"C:\Office\SOCIALCONNECTOR.DLL", entry.Command);
        Assert.False(asked);
    }

    [Fact]
    public void AClickToRunClassWithoutItsOwnServerIsResolvedAsUsual()
    {
        const string C2R = @"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software";
        Set(RegistryHive.LocalMachine, $@"{C2R}\Microsoft\Office\Word\Addins\Odd.Connect", "LoadBehavior", 3);
        Set(RegistryHive.LocalMachine, $@"{C2R}\Classes\Odd.Connect\CLSID", null, "{8}");

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, Resolve).Enumerate());

        Assert.Equal(@"C:\Servers\{8}-64.dll", entry.Command);
    }

    [Theory]
    [InlineData("CLSID", @"..\..\Elsewhere")]
    [InlineData("CurVer", @"Other.Prog\Nested")]
    public void AClassThatWouldReachElsewhereIsNotFollowed(string kind, string value)
    {
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Word\Addins\Bad.Addin", "LoadBehavior", 3);
        Set(RegistryHive.CurrentUser, $@"SOFTWARE\Classes\Bad.Addin\{kind}", null, value);
        // What the nested name would reach, were it followed.
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Classes\Other.Prog\Nested\CLSID", null, "{9}");
        var asked = false;

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, (_, _) => { asked = true; return (true, "x"); }).Enumerate());

        Assert.Equal("Bad.Addin", entry.Command);
        Assert.False(asked);
    }

    [Fact]
    public void AnOfficeAddinWithoutAClassIsShownByItsProgId()
    {
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Word\Addins\Orphan.Addin", "LoadBehavior", 3);

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, Resolve).Enumerate());

        Assert.Equal("Orphan.Addin", entry.Command);
    }

    [Fact]
    public void AnOfficeAddinWhoseClassCannotBeReadIsCounted()
    {
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Word\Addins\X.Addin", "LoadBehavior", 3);
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Classes\X.Addin\CLSID", null, "{3}");
        var enumerator = new OfficeAddinEnumerator(Open, (_, _) => (false, null));

        var entry = Assert.Single(enumerator.Enumerate());

        Assert.Equal("X.Addin", entry.Command);
        Assert.Equal(1, enumerator.UnreadableLocations);
    }

    [Fact]
    public void AVstoAddinIsCheckedAsTheAssemblyBesideItsManifest()
    {
        var folder = Directory.CreateTempSubdirectory("winsight-vsto-").FullName;
        var manifest = Path.Combine(folder, "AddIn.vsto");
        var assembly = Path.Combine(folder, "AddIn.dll");
        File.WriteAllText(assembly, string.Empty);
        _files.Add(assembly);
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Excel\Addins\Vsto.AddIn", "LoadBehavior", 3);
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office\Excel\Addins\Vsto.AddIn", "Manifest",
            new Uri(manifest).AbsoluteUri + "|vstolocal");

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, Resolve).Enumerate());

        Assert.Equal(assembly, entry.Command);
    }

    /// <summary>
    /// A manifest named by a path that starts with two backslashes is never opened, even one that
    /// would lead back to this computer: the same spelling reaches a share.
    /// </summary>
    [Fact]
    public void AManifestNamedLikeAShareIsNotOpened()
    {
        var folder = Directory.CreateTempSubdirectory("winsight-vsto-").FullName;
        var assembly = Path.Combine(folder, "AddIn.dll");
        File.WriteAllText(assembly, string.Empty);
        _files.Add(assembly);
        var manifest = @"\\?\" + Path.Combine(folder, "AddIn.vsto");

        Assert.Equal(manifest, OfficeAddinEnumerator.VstoAssembly(manifest));
    }

    [Theory]
    [InlineData(@"file:///C:/WinSight-none/AddIn.vsto|vstolocal", @"C:\WinSight-none\AddIn.vsto")]
    [InlineData(@"\\server\share\AddIn.vsto", @"\\server\share\AddIn.vsto")]
    [InlineData(@"AddIn.vsto", @"AddIn.vsto")]
    public void AVstoManifestWithoutALocalAssemblyIsCheckedAsItself(string manifest, string expected) =>
        Assert.Equal(expected, OfficeAddinEnumerator.VstoAssembly(manifest));

    [Fact]
    public void TheOfficeTestKeyIsFound()
    {
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Office test\Special\Perf", null, @"C:\Users\Public\perf.dll");

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, Resolve).Enumerate());

        Assert.Equal(AutostartVector.OfficeTest, entry.Vector);
        Assert.Equal(@"C:\Users\Public\perf.dll", entry.Command);
        Assert.EndsWith("[(Default)]", entry.Location, StringComparison.Ordinal);
    }

    [Fact]
    public void EveryOfficeApplicationIsRead()
    {
        foreach (var application in OfficeAddinEnumerator.Applications)
        {
            Set(RegistryHive.CurrentUser, $@"SOFTWARE\Microsoft\Office\{application}\Addins\A", "LoadBehavior", 2);
        }

        var entries = new OfficeAddinEnumerator(Open, Resolve).Enumerate().ToList();

        Assert.Equal(OfficeAddinEnumerator.Applications.Length, entries.Count);
    }

    [Fact]
    public void ClickToRunOfficeAddinsAreRead()
    {
        Set(RegistryHive.LocalMachine,
            @"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Microsoft\Office\Word\Addins\C2R.Addin",
            "LoadBehavior", 3);

        var entry = Assert.Single(new OfficeAddinEnumerator(Open, Resolve).Enumerate());

        Assert.Contains("ClickToRun", entry.Location, StringComparison.Ordinal);
    }

    [Fact]
    public void NetworkProvidersAreFollowedInOrder()
    {
        Set(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order", "ProviderOrder",
            "RDPNP, LanmanWorkstation,,NoPath,rdpnp");
        Set(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Services\RDPNP\NetworkProvider", "ProviderPath",
            @"%SystemRoot%\System32\drprov.dll");
        Set(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\NetworkProvider", "ProviderPath",
            @"C:\Windows\System32\ntlanman.dll");
        Set(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Services\NoPath\NetworkProvider", "Name", "x");

        var entries = new NetworkProviderEnumerator(Open).Enumerate().ToList();

        Assert.Equal(["RDPNP", "LanmanWorkstation"], entries.Select(e => e.Name));
        // Kept unexpanded: the image resolver expands it, as for every other surface.
        Assert.Equal(@"%SystemRoot%\System32\drprov.dll", entries[0].Command);
        Assert.All(entries, e => Assert.Equal(AutostartVector.NetworkProvider, e.Vector));
    }

    [Fact]
    public void ANetworkProviderNameThatReachesOutsideServicesIsNotFollowed()
    {
        Set(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order", "ProviderOrder", @"..\..\Elsewhere");
        var enumerator = new NetworkProviderEnumerator(Open);

        Assert.Empty(enumerator.Enumerate());
        Assert.Equal(1, enumerator.UnreadableLocations);
    }

    [Fact]
    public void MultimediaDriversAreReadInBothViews()
    {
        const string Path = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32";
        Set(RegistryHive.LocalMachine, RegistryView.Registry64, Path, "msacm.imaadpcm", "imaadp32.acm");
        Set(RegistryHive.LocalMachine, RegistryView.Registry64, Path, "vidc.evil", @"C:\Users\Public\codec.dll");
        Set(RegistryHive.LocalMachine, RegistryView.Registry32, Path, "midimapper", "midimap.dll");
        Set(RegistryHive.LocalMachine, RegistryView.Registry32, Path, "wave", "   ");

        var entries = new MultimediaDriverEnumerator(Open).Enumerate().ToList();

        Assert.Equal(3, entries.Count);
        Assert.Contains(entries, e => e.Name == "vidc.evil" && e.Command == @"C:\Users\Public\codec.dll");
        Assert.Equal(LoaderContext.Wow64Process, Assert.Single(entries, e => e.Name == "midimapper").Loader);
    }

    [Fact]
    public void SharedTaskSchedulerClassesAreResolved()
    {
        const string Path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler";
        Set(RegistryHive.LocalMachine, RegistryView.Registry64, Path, "{4}", "Evil");
        Set(RegistryHive.LocalMachine, RegistryView.Registry32, Path, "{5}", "Evil32");

        var entries = new SharedTaskSchedulerEnumerator(Open, Resolve).Enumerate().ToList();

        Assert.Equal([@"C:\Servers\{4}-64.dll", @"C:\Servers\{5}-32.dll"], entries.Select(e => e.Command));
        Assert.All(entries, e => Assert.Equal(AutostartVector.SharedTaskScheduler, e.Vector));
    }

    [Fact]
    public void ASharedTaskSchedulerClassThatCannotBeReadIsCountedAndAClassWithoutServerIsShown()
    {
        const string Path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler";
        Set(RegistryHive.LocalMachine, Path, "{refused}", "x");
        Set(RegistryHive.LocalMachine, Path, "{orphan}", "y");
        var enumerator = new SharedTaskSchedulerEnumerator(
            Open, (clsid, _) => clsid == "{refused}" ? (false, null) : (true, null));

        var entry = Assert.Single(enumerator.Enumerate());

        Assert.Equal("{orphan}", entry.Command);
        Assert.Equal(1, enumerator.UnreadableLocations);
    }

    [Fact]
    public void TheRemoteDesktopInitialProgramIsFound()
    {
        Set(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "InitialProgram", @"C:\Kiosk\app.exe");
        Set(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "fInheritInitialProgram", 1);
        Set(RegistryHive.CurrentUser, @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "InitialProgram", "");

        var entry = Assert.Single(new RemoteDesktopProgramEnumerator(Open).Enumerate());

        Assert.Equal(AutostartVector.RemoteDesktopProgram, entry.Vector);
        Assert.Equal(@"C:\Kiosk\app.exe", entry.Command);
    }

    /// <summary>A refused hive is counted, so the surface says it is incomplete instead of empty.</summary>
    [Fact]
    public void EverySurfaceCountsARefusedHive()
    {
        IAutostartEnumerator[] enumerators =
        [
            new LogonScriptEnumerator(Refuse),
            new CommandProcessorAutoRunEnumerator(Refuse),
            new GroupPolicyScriptEnumerator(Refuse),
            new OfficeAddinEnumerator(Refuse, Resolve),
            new NetworkProviderEnumerator(Refuse),
            new MultimediaDriverEnumerator(Refuse),
            new SharedTaskSchedulerEnumerator(Refuse, Resolve),
            new RemoteDesktopProgramEnumerator(Refuse),
        ];

        foreach (var enumerator in enumerators)
        {
            Assert.Empty(enumerator.Enumerate());
            Assert.True(enumerator.UnreadableLocations > 0, enumerator.Surface);
        }
    }

    [Fact]
    public void ACountResetsOnTheNextScan()
    {
        var refused = true;
        var enumerator = new LogonScriptEnumerator((hive, view) => refused ? Refuse(hive, view) : Open(hive, view));
        _ = enumerator.Enumerate();
        refused = false;

        _ = enumerator.Enumerate();

        Assert.Equal(0, enumerator.UnreadableLocations);
    }

    /// <summary>
    /// The default scan reads each new surface, each says when an empty result proves absence, and
    /// each tells Guardian where to watch.
    /// </summary>
    [Fact]
    public void TheDefaultScanCoversEveryNewSurfaceAndWatchesIt()
    {
        var late = PersistenceScanner.DefaultEnumerators().OfType<RegistrySurfaceEnumerator>().ToList();

        Assert.Equal(8, late.Count);
        Assert.All(late, enumerator =>
        {
            Assert.True(enumerator.CanConfirmAbsence);
            Assert.NotEmpty(enumerator.WatchTargets);
            Assert.All(enumerator.WatchTargets, target => Assert.Equal(PersistenceWatchKind.Registry, target.Kind));
        });
        Assert.Equal(late.Count, late.Select(enumerator => enumerator.Surface).Distinct().Count());
    }

    /// <summary>The real machine reads without error, whatever it holds.</summary>
    [Fact]
    public void TheRealRegistryIsReadable()
    {
        foreach (var enumerator in PersistenceScanner.DefaultEnumerators().OfType<RegistrySurfaceEnumerator>())
        {
            Assert.All(enumerator.Enumerate(), entry => Assert.False(string.IsNullOrWhiteSpace(entry.Command)));
        }
    }
}

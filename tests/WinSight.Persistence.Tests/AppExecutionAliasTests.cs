using System.Diagnostics;
using System.Text;

using WinSight.Core;

using Xunit;

namespace WinSight.Persistence.Tests;

/// <summary>
/// The Run value of Microsoft Teams starts <c>%LOCALAPPDATA%\Microsoft\WindowsApps\MSTeams_8wekyb3d8bbwe\ms-teams.exe</c>,
/// an app execution alias. The scan now reads where the alias points and checks the program there,
/// but only when that program lies inside the package Windows installed under the alias's name.
/// </summary>
public sealed class AppExecutionAliasTests : IDisposable
{
    private const string Family = "MSTeams_8wekyb3d8bbwe";
    private const string Installed = @"C:\Program Files\WindowsApps\MSTeams_26276.513.5241.9675_x64__8wekyb3d8bbwe";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "ws-alias-" + Guid.NewGuid().ToString("N"));

    public AppExecutionAliasTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort: a leftover temp folder must not fail the run.
        }
    }

    /// <summary>The reparse data of the real Teams alias, as <c>fsutil reparsepoint query</c> shows it.</summary>
    private static byte[] Link(
        string family = Family, string app = Family + "!MSTeams", string target = Installed + @"\ms-teams.exe", uint version = 3)
    {
        var strings = Encoding.Unicode.GetBytes($"{family}\0{app}\0{target}\0" + "0\0");
        return [.. BitConverter.GetBytes(version), .. strings];
    }

    private static AutomaticFileAccess.ReparsePointData Alias(byte[] data, uint tag = AutomaticFileAccess.AppExecutionLinkTag) =>
        new(tag, data);

    private sealed class Packages(params string[] folders) : IPackageLocationSource
    {
        public IReadOnlyList<string> InstalledPathsOf(string packageFamily) => folders;
    }

    private static string? Resolve(AutomaticFileAccess.ReparsePointData? data, params string[] installed) =>
        new AppExecutionAliasResolver(new Packages(installed), _ => data).TargetOf(@"C:\Users\me\AppData\Local\Microsoft\WindowsApps\x.exe");

    [Fact]
    public void TheTeamsLinkParses()
    {
        var link = AppExecutionLink.Parse(Link());

        Assert.Equal(new AppExecutionLink(Family, Family + "!MSTeams", Installed + @"\ms-teams.exe"), link);
    }

    [Theory]
    [InlineData(2u, Family, Family + "!MSTeams")]
    [InlineData(3u, "not a family", "not a family!MSTeams")]
    [InlineData(3u, Family, "Other_8wekyb3d8bbwe!MSTeams")]
    [InlineData(3u, Family, Family + "!")]
    public void AMalformedLinkIsRefused(uint version, string family, string app) =>
        Assert.Null(AppExecutionLink.Parse(Link(family, app, version: version)));

    [Theory]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 3, 0, 0, 0 })]
    [InlineData(new byte[] { 3, 0, 0, 0, 65 })]
    public void TruncatedDataIsRefused(byte[] data) => Assert.Null(AppExecutionLink.Parse(data));

    [Fact]
    public void ATargetInsideItsInstalledPackageIsTheProgram() =>
        Assert.Equal(Installed + @"\ms-teams.exe", Resolve(Alias(Link()), Installed));

    [Fact]
    public void ATargetOutsideItsPackageIsNotVouchedFor() =>
        Assert.Null(Resolve(Alias(Link(target: @"C:\Users\me\AppData\Roaming\evil.exe")), Installed));

    [Fact]
    public void ASiblingFolderWithTheSamePrefixIsOutside() =>
        Assert.Null(Resolve(Alias(Link(target: Installed + @"0\ms-teams.exe")), Installed));

    [Fact]
    public void ATargetThatClimbsOutOfThePackageIsOutside() =>
        Assert.Null(Resolve(Alias(Link(target: Installed + @"\..\Other\ms-teams.exe")), Installed));

    [Fact]
    public void APackageThatIsNotInstalledProvesNothing() => Assert.Null(Resolve(Alias(Link())));

    [Theory]
    [InlineData(@"\\server\share\ms-teams.exe")]
    [InlineData(@"ms-teams.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\MSTeams_x\ms-teams.dll")]
    public void ATargetThatIsNotALocalProgramIsRefused(string target) =>
        Assert.Null(Resolve(Alias(Link(target: target)), @"C:\Program Files\WindowsApps\MSTeams_x", @"\\server\share"));

    [Fact]
    public void AnotherReparseTagIsNotAnAlias() =>
        Assert.Null(Resolve(Alias(Link(), tag: 0xA000000C), Installed));

    [Fact]
    public void NoReparsePointIsNoAlias() => Assert.Null(Resolve(null, Installed));

    [Fact]
    public void AFailingPackageLookupLeavesTheEntryUnverified()
    {
        var resolver = new AppExecutionAliasResolver(new ThrowingPackages(), _ => Alias(Link()));

        Assert.Null(resolver.TargetOf(@"C:\x.exe"));
    }

    private sealed class ThrowingPackages : IPackageLocationSource
    {
        public IReadOnlyList<string> InstalledPathsOf(string packageFamily) =>
            throw new UnauthorizedAccessException();
    }

    [Fact]
    public void AnOrdinaryFileHasNoReparseData()
    {
        var file = Path.Combine(_root, "plain.exe");
        File.WriteAllBytes(file, [0x4D, 0x5A]);

        Assert.Null(AutomaticFileAccess.TryReadReparsePoint(file));
    }

    /// <summary>
    /// The native read against the real thing, on a computer that has an alias (every Windows 11 with
    /// the Store has several). Without one there is nothing to read and nothing to assert.
    /// </summary>
    [Fact]
    public void ARealAliasOfThisComputerIsReadAndParsed()
    {
        var folder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps");
        var alias = Directory.Exists(folder)
            ? Directory.EnumerateFiles(folder, "*.exe").FirstOrDefault()
            : null;
        if (alias is null)
        {
            return;
        }

        var data = AutomaticFileAccess.TryReadReparsePoint(alias);

        Assert.NotNull(data);
        Assert.Equal(AutomaticFileAccess.AppExecutionLinkTag, data.Tag);
        var link = AppExecutionLink.Parse(data.Data);
        Assert.NotNull(link);
        Assert.EndsWith(".exe", link.Target, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AJunctionIsNotReadAsAnAlias()
    {
        // A junction is a directory: the read refuses it rather than following it.
        Assert.Null(AutomaticFileAccess.TryReadReparsePoint(Junction()));
    }

    [Fact]
    public void TheScanChecksTheProgramBehindAProvenAlias()
    {
        var alias = Junction();
        var program = Path.Combine(Environment.SystemDirectory, "notepad.exe");

        var entry = Scan($"\"{alias}\" --autostart", new Aliases(alias, program));

        Assert.Equal(program, entry.ImagePath, ignoreCase: true);
        Assert.Equal(alias, entry.AppExecutionAlias);
        Assert.Equal(ImageResolutionStatus.Present, entry.ImageStatus);
        Assert.False(entry.IsUnverified);
    }

    [Fact]
    public void AnUnprovenAliasStaysUnverified()
    {
        var alias = Junction();

        var entry = Scan($"\"{alias}\" --autostart", new Aliases(alias, null));

        Assert.Null(entry.ImagePath);
        Assert.Null(entry.AppExecutionAlias);
        Assert.Equal(ImageResolutionStatus.Unresolved, entry.ImageStatus);
        Assert.True(entry.IsUnverified);
    }

    [Fact]
    public void AnOrdinaryCommandIsNeverAskedAbout()
    {
        var aliases = new Aliases(@"C:\never", null);

        Scan($"\"{Path.Combine(Environment.SystemDirectory, "notepad.exe")}\"", aliases);

        Assert.Empty(aliases.Asked);
    }

    /// <summary>A reparse point the scan refuses to open, standing in for an alias (creating one needs no privilege).</summary>
    private string Junction()
    {
        var target = Directory.CreateDirectory(Path.Combine(_root, "target")).FullName;
        var link = Path.Combine(_root, "ms-teams.exe");
        using var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{target}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        })!;
        mklink.WaitForExit();
        Assert.Equal(0, mklink.ExitCode);
        return link;
    }

    private sealed class Aliases(string alias, string? program) : IAppExecutionAliasResolver
    {
        public List<string> Asked { get; } = [];

        public string? TargetOf(string aliasPath)
        {
            Asked.Add(aliasPath);
            return string.Equals(aliasPath, alias, StringComparison.OrdinalIgnoreCase) ? program : null;
        }
    }

    private static AutostartEntry Scan(string command, IAppExecutionAliasResolver aliases)
    {
        var scan = new PersistenceScanner(
            [new OneEntry(new RawAutostart(AutostartVector.RunKey, "Teams", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", command))],
            new TrustedVerifier(),
            aliases).ScanWithCoverage();
        return Assert.Single(scan.Entries);
    }

    private sealed class OneEntry(RawAutostart entry) : IAutostartEnumerator
    {
        public string Surface => "Run";

        public IEnumerable<RawAutostart> Enumerate() => [entry];
    }

    private sealed class TrustedVerifier : ISignatureVerifier
    {
        public SignatureVerdict Verify(string path, CancellationToken cancellationToken = default) =>
            new(SignatureState.SignedTrusted, "CN=Microsoft Corporation");

        public IReadOnlyDictionary<string, SignatureVerdict> VerifyMany(
            IReadOnlyCollection<string> paths, CancellationToken cancellationToken = default) =>
            paths.Distinct(StringComparer.OrdinalIgnoreCase).ToDictionary(
                path => path, path => Verify(path, cancellationToken), StringComparer.OrdinalIgnoreCase);
    }
}

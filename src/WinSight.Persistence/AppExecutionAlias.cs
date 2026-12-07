using System.Text;
using System.Text.RegularExpressions;

using WinSight.Core;

namespace WinSight.Persistence;

/// <summary>
/// What an app execution alias says it starts: the reparse data Windows reads when the alias is run.
/// </summary>
/// <param name="PackageFamily">The package the alias belongs to, such as <c>MSTeams_8wekyb3d8bbwe</c>.</param>
/// <param name="AppUserModelId">The application in that package, <c>family!app</c>.</param>
/// <param name="Target">The executable Windows starts.</param>
public sealed partial record AppExecutionLink(string PackageFamily, string AppUserModelId, string Target)
{
    // Version 3 is the only layout Windows writes: a 32-bit version, then NUL-terminated UTF-16
    // strings - package family, application id, target executable, application type.
    private const uint SupportedVersion = 3;

    /// <summary>The link in <paramref name="data"/>, or null for anything that is not a well-formed one.</summary>
    /// <remarks>
    /// The data comes from a file in the user's own profile, which any program of the user can write.
    /// Nothing in it is believed until <see cref="AppExecutionAliasResolver"/> has checked it against
    /// the package Windows has installed.
    /// </remarks>
    public static AppExecutionLink? Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4 || BitConverter.ToUInt32(data[..4]) != SupportedVersion || (data.Length - 4) % 2 != 0)
        {
            return null;
        }
        var strings = Encoding.Unicode.GetString(data[4..]).Split('\0');
        // Three strings and their terminators at least; the application type that follows is unused.
        if (strings.Length < 4)
        {
            return null;
        }
        var (family, app, target) = (strings[0], strings[1], strings[2]);
        return IsPackageFamily(family)
            && app.StartsWith(family + "!", StringComparison.OrdinalIgnoreCase)
            && app.Length > family.Length + 1
            && target.Length > 0
            ? new AppExecutionLink(family, app, target)
            : null;
    }

    internal static bool IsPackageFamily(string value) => WholeFamily().IsMatch(value);

    [GeneratedRegex(@"\A[A-Za-z0-9.-]{1,50}_[a-z0-9]{13}\z", RegexOptions.CultureInvariant)]
    private static partial Regex WholeFamily();
}

/// <summary>Where Windows has installed a package for the current user.</summary>
public interface IPackageLocationSource
{
    /// <summary>The installation folders of <paramref name="packageFamily"/>; empty when it is not installed.</summary>
    IReadOnlyList<string> InstalledPathsOf(string packageFamily);
}

/// <summary>
/// The production <see cref="IPackageLocationSource"/>: asks Windows for the current user's package.
/// </summary>
/// <remarks>
/// Only the read members of <see cref="Windows.Management.Deployment.PackageManager"/> and
/// <see cref="Windows.ApplicationModel.Package"/> are used; <c>McpSideEffectBoundaryTests</c> pins
/// them. Under the service account there are no packages and the answer is empty.
/// </remarks>
public sealed class InstalledPackageLocationSource : IPackageLocationSource
{
    public IReadOnlyList<string> InstalledPathsOf(string packageFamily) =>
        [.. new Windows.Management.Deployment.PackageManager()
            .FindPackagesForUser(string.Empty, packageFamily)
            .Select(package => package.InstalledPath)
            .Where(path => !string.IsNullOrEmpty(path))];
}

/// <summary>Finds the program an app execution alias starts, when it can be shown to be the package's.</summary>
public interface IAppExecutionAliasResolver
{
    /// <summary>The executable the alias at <paramref name="aliasPath"/> starts, or null when unproven.</summary>
    string? TargetOf(string aliasPath);
}

/// <summary>
/// Resolves an app execution alias - the zero-byte files under
/// <c>%LOCALAPPDATA%\Microsoft\WindowsApps</c> through which a packaged application is started, as
/// the Run value of Microsoft Teams does - to the executable Windows starts.
/// </summary>
/// <remarks>
/// <para>
/// The alias is a reparse point, which the scan never follows. Its data is read in place, and names a
/// package, an application and a target executable. All three are in a file the user's programs can
/// write, so a forged alias can name any program and any package. The target is accepted only when
/// it lies inside the installation folder Windows itself reports for that package; then the target
/// is resolved and its signature verified like any other file. A target outside its package, a
/// package that is not installed, or a link that does not parse leaves the entry "not verified",
/// as before, rather than vouching for something the alias only claims.
/// </para>
/// <para>
/// Reading the reparse data needs <c>DeviceIoControl</c> with <c>FSCTL_GET_REPARSE_POINT</c>, and the
/// package lookup <c>Package.InstalledPath</c>; both are queries, reviewed in
/// <c>McpSideEffectBoundaryTests</c>.
/// </para>
/// </remarks>
public sealed class AppExecutionAliasResolver : IAppExecutionAliasResolver
{
    private readonly IPackageLocationSource _packages;
    private readonly Func<string, AutomaticFileAccess.ReparsePointData?> _read;

    public AppExecutionAliasResolver(
        IPackageLocationSource? packages = null,
        Func<string, AutomaticFileAccess.ReparsePointData?>? readReparsePoint = null)
    {
        _packages = packages ?? new InstalledPackageLocationSource();
        _read = readReparsePoint ?? (path => AutomaticFileAccess.TryReadReparsePoint(path));
    }

    public string? TargetOf(string aliasPath)
    {
        try
        {
            if (_read(aliasPath) is not { Tag: AutomaticFileAccess.AppExecutionLinkTag } data
                || AppExecutionLink.Parse(data.Data) is not { } link
                || !Path.IsPathFullyQualified(link.Target)
                || link.Target.StartsWith(@"\\", StringComparison.Ordinal)
                || !link.Target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
            var target = Path.GetFullPath(link.Target);
            return _packages.InstalledPathsOf(link.PackageFamily).Any(folder => IsInside(target, folder))
                ? target
                : null;
        }
        catch (Exception ex) when (!PersistenceMonitor.IsCatastrophic(ex))
        {
            // The package lookup is a convenience. Whatever Windows refused, the entry stays unverified.
            return null;
        }
    }

    internal static bool IsInside(string target, string folder)
    {
        if (!Path.IsPathFullyQualified(folder) || folder.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return false;
        }
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder)) + Path.DirectorySeparatorChar;
        return target.StartsWith(root, StringComparison.OrdinalIgnoreCase) && target.Length > root.Length;
    }
}

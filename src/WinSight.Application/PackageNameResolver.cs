using System.Text.RegularExpressions;

using WinSight.AvMonitor;
using WinSight.NetMonitor;

namespace WinSight.Application;

/// <summary>Reads the name an installed package shows to its user, behind an interface for testing.</summary>
public interface IPackageNameSource
{
    /// <summary>The display name, or null when the package is not installed for this user.</summary>
    string? DisplayNameOf(string packageFamily);
}

/// <summary>
/// The production <see cref="IPackageNameSource"/>: asks Windows for the current user's package.
/// </summary>
/// <remarks>
/// Only the read call of <see cref="Windows.Management.Deployment.PackageManager"/> is used; the type
/// also installs and removes packages, so <c>McpSideEffectBoundaryTests</c> pins which members MCP can
/// reach. Reading the registry instead was rejected: it often returns an unresolved
/// <c>ms-resource:</c> reference rather than a name.
/// </remarks>
public sealed class InstalledPackageNameSource : IPackageNameSource
{
    public string? DisplayNameOf(string packageFamily) =>
        new Windows.Management.Deployment.PackageManager()
            .FindPackagesForUser(string.Empty, packageFamily)
            .FirstOrDefault()
            ?.DisplayName;
}

/// <summary>
/// Turns a package family into the name its owner knows it by.
/// </summary>
/// <remarks>
/// <b>The name is not evidence.</b> Whoever published the package chose it, so a malicious package can
/// call itself "Windows Camera". The family carries the publisher's hash and cannot be chosen, which is
/// why <see cref="AvPresenter.Label"/> always shows it beside the name, and why a name that itself
/// contains a family is refused.
/// </remarks>
public sealed partial class PackageNameResolver
{
    /// <summary>Short enough that the family beside the name stays in view in the dashboard list.</summary>
    internal const int MaxNameLength = 40;

    private readonly IPackageNameSource _source;

    public PackageNameResolver(IPackageNameSource source) =>
        _source = source ?? throw new ArgumentNullException(nameof(source));

    /// <summary>The readable name, or null when there is none to show.</summary>
    public string? NameOf(DeviceUsage usage)
    {
        ArgumentNullException.ThrowIfNull(usage);
        return usage.Packaged ? NameOfFamily(usage.App) : null;
    }

    /// <summary>The same name, for a family that comes from somewhere else than a camera use.</summary>
    public string? NameOfFamily(string family)
    {
        // The value is read from Windows' records: anything but a family never reaches the lookup.
        if (!IsPackageFamily(family))
        {
            return null;
        }
        try
        {
            return Clean(_source.DisplayNameOf(family));
        }
        catch (Exception ex) when (!EtwFailure.IsCatastrophic(ex))
        {
            // The name is a convenience. Whatever Windows refused, the family is still reported.
            return null;
        }
    }

    /// <summary>
    /// The same lookup, remembered for the length of one scan: an app is usually listed for both
    /// devices. Nothing is kept longer, since a package can be updated or replaced.
    /// </summary>
    public Func<DeviceUsage, string?> ForOneScan()
    {
        var known = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        return usage =>
        {
            ArgumentNullException.ThrowIfNull(usage);
            if (!usage.Packaged)
            {
                return null;
            }
            if (!known.TryGetValue(usage.App, out var name))
            {
                name = NameOf(usage);
                known.Add(usage.App, name);
            }
            return name;
        };
    }

    internal static bool IsPackageFamily(string? value) => value is not null && WholeFamily().IsMatch(value);

    private static string? Clean(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)
            || raw.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase)
            || AnyFamily().IsMatch(raw))
        {
            return null;
        }
        // The journal separates its parts with a bar (see CameraMicJournalDetail).
        var name = Whitespace().Replace(raw.Replace('|', '/'), " ").Trim();
        if (name.Length <= MaxNameLength)
        {
            return name;
        }
        var kept = name[..(MaxNameLength - 1)];
        return (char.IsHighSurrogate(kept[^1]) ? kept[..^1] : kept) + "…";
    }

    [GeneratedRegex(@"\A[A-Za-z0-9.-]{1,50}_[a-z0-9]{13}\z", RegexOptions.CultureInvariant)]
    private static partial Regex WholeFamily();

    [GeneratedRegex(@"[A-Za-z0-9.-]_[A-Za-z0-9]{13}(?![A-Za-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex AnyFamily();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex Whitespace();
}

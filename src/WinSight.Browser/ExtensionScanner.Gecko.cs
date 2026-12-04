using System.Text.Json;

using WinSight.Core;

namespace WinSight.Browser;

/// <summary>
/// Firefox and its forks. A profile lists every add-on in <c>extensions.json</c>: where it was loaded from,
/// whether its signature holds, and the permissions the user granted. That list is read; the packages
/// themselves are not opened.
/// </summary>
public sealed partial class ExtensionScanner
{
    // An ordinary list is under a megabyte; a profile with hundreds of add-ons stays well below this.
    private const long MaximumGeckoListBytes = 32L * 1024 * 1024;
    private const long MaximumProfilesIniBytes = 1024 * 1024;

    // Mozilla's own: built-in, shipped with Firefox, or updated by Mozilla outside the add-on store.
    private static readonly HashSet<string> MozillaLocations = new(StringComparer.Ordinal)
    {
        "app-builtin", "app-system-defaults", "app-system-addons",
    };

    private static readonly (string Name, string Folder)[] GeckoBrowsers =
    [
        ("Firefox", Path.Combine("Mozilla", "Firefox")),
        ("LibreWolf", "librewolf"),
        ("Waterfox", "Waterfox"),
        ("Floorp", "Floorp"),
        ("Zen", "zen"),
    ];

    /// <summary>
    /// The profiles of a Firefox-family browser: where <c>profiles.ini</c> says, or else every folder of
    /// <c>Profiles</c>. A profile on another computer is counted as unread, never opened.
    /// </summary>
    public static AcquisitionSnapshot<string> GeckoProfiles(string userData)
    {
        ArgumentNullException.ThrowIfNull(userData);
        var ini = Path.Combine(userData, "profiles.ini");
        if (!AutomaticFileAccess.FileExists(ini))
        {
            var all = Path.Combine(userData, "Profiles");
            if (!DirectoryPresent(all, out var absentUnreadable))
            {
                return new AcquisitionSnapshot<string>([], absentUnreadable ? 1 : 0);
            }
            var folders = SafeEnumerate(all, out var unreadable);
            return new AcquisitionSnapshot<string>(folders, unreadable ? 1 : 0);
        }
        var lines = ReadLines(ini);
        if (lines is null)
        {
            return new AcquisitionSnapshot<string>([], unreadableSources: 1);
        }
        var profiles = new List<string>();
        var unreadableSources = 0;
        foreach (var (path, relative) in ProfileEntries(lines))
        {
            if (path.Contains('\0', StringComparison.Ordinal))
            {
                unreadableSources++;
                continue;
            }
            var folder = relative ? Path.Combine(userData, path.Replace('/', '\\')) : path;
            if (!Path.IsPathFullyQualified(folder) || !AutomaticFileAccess.IsLocal(folder))
            {
                unreadableSources++;
                continue;
            }
            if (DirectoryPresent(folder, out var unreadable))
            {
                profiles.Add(folder);
            }
            else if (unreadable)
            {
                unreadableSources++;
            }
        }
        return new AcquisitionSnapshot<string>(profiles, unreadableSources);
    }

    private static IEnumerable<(string Path, bool Relative)> ProfileEntries(IReadOnlyList<string> lines)
    {
        string? path = null;
        var relative = true;
        var inProfile = false;
        foreach (var raw in lines.Select(line => line.Trim()).Append("[end]"))
        {
            if (raw.StartsWith('['))
            {
                if (inProfile && !string.IsNullOrWhiteSpace(path))
                {
                    yield return (path, relative);
                }
                inProfile = raw.StartsWith("[Profile", StringComparison.OrdinalIgnoreCase);
                path = null;
                relative = true;
            }
            else if (raw.StartsWith("Path=", StringComparison.OrdinalIgnoreCase))
            {
                path = raw["Path=".Length..];
            }
            else if (raw.StartsWith("IsRelative=", StringComparison.OrdinalIgnoreCase))
            {
                relative = raw["IsRelative=".Length..] != "0";
            }
        }
    }

    private static List<string>? ReadLines(string path)
    {
        try
        {
            using var lease = AutomaticFileAccess.TryAcquire(path);
            if (lease is null || lease.IsDirectory || lease.Length > MaximumProfilesIniBytes)
            {
                return null;
            }
            using var reader = new StreamReader(lease.OpenRead());
            var lines = new List<string>();
            while (reader.ReadLine() is { } line)
            {
                lines.Add(line);
            }
            return lease.IsCurrent() ? lines : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void AddGeckoRoots(string roaming, List<Root> roots, ref int unreadableSources)
    {
        foreach (var (name, folder) in GeckoBrowsers)
        {
            var userData = Path.Combine(roaming, folder);
            if (!DirectoryPresent(userData, out var unreadable))
            {
                unreadableSources += unreadable ? 1 : 0;
                continue;
            }
            var profiles = GeckoProfiles(userData);
            unreadableSources += profiles.UnreadableSources;
            roots.AddRange(profiles.Items.Select(profile => Root.Gecko(name, profile)));
        }
    }

    private static void ScanGeckoProfile(
        Root root, List<BrowserExtension> results, ref int unreadableSources, ref int unreadableItems)
    {
        var list = Path.Combine(root.ProfileDir!, "extensions.json");
        if (!AutomaticFileAccess.FileExists(list))
        {
            return;
        }
        try
        {
            using var doc = ParseJson(list, MaximumGeckoListBytes);
            if (doc is null || doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("addons", out var addons)
                || addons.ValueKind != JsonValueKind.Array)
            {
                unreadableSources++;
                return;
            }
            foreach (var addon in addons.EnumerateArray())
            {
                try
                {
                    if (ReadGeckoAddon(root.Browser, addon) is { } extension)
                    {
                        results.Add(extension);
                    }
                }
                catch (JsonException)
                {
                    unreadableItems++;
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            unreadableSources++;
        }
    }

    /// <summary>One add-on, or null when it is not an extension somebody else chose.</summary>
    private static BrowserExtension? ReadGeckoAddon(string browser, JsonElement addon)
    {
        if (addon.ValueKind != JsonValueKind.Object || ReadOptionalString(addon, "id") is not { Length: > 0 } id)
        {
            throw new JsonException("An add-on has no identifier.");
        }
        var location = ReadOptionalString(addon, "location") ?? string.Empty;
        if (ReadOptionalString(addon, "type") != "extension" || MozillaLocations.Contains(location))
        {
            return null;
        }
        var permissions = new List<string>();
        var origins = new List<string>();
        foreach (var name in new[] { "userPermissions", "optionalPermissions", "requestedPermissions" })
        {
            if (!addon.TryGetProperty(name, out var set) || set.ValueKind == JsonValueKind.Null)
            {
                continue;
            }
            if (set.ValueKind != JsonValueKind.Object)
            {
                throw new JsonException("An add-on permission set is not an object.");
            }
            permissions.AddRange(ReadStringArray(set, "permissions"));
            origins.AddRange(ReadStringArray(set, "origins"));
        }
        // Firefox records -2 broken, -1 unknown, 0 missing; 1 to 4 are signatures it accepts.
        int? signedState = addon.TryGetProperty("signedState", out var signed)
            && signed.ValueKind == JsonValueKind.Number && signed.TryGetInt32(out var state)
                ? state
                : null;
        var shown = addon.TryGetProperty("defaultLocale", out var locale) && locale.ValueKind == JsonValueKind.Object
            ? DisplayString(locale, "name")
            : null;
        return new BrowserExtension(
            browser,
            id,
            string.IsNullOrWhiteSpace(shown) ? id : shown,
            DisplayString(addon, "version"),
            permissions.Distinct().ToList(),
            origins.Distinct().ToList(),
            DisplayString(addon, "path") ?? string.Empty)
        {
            Location = location switch
            {
                "app-profile" => ExtensionLocation.Profile,
                "app-temporary" => ExtensionLocation.Temporary,
                // The registry, Program Files or a folder of the computer: another program put it there.
                _ => ExtensionLocation.Sideloaded,
            },
            Unsigned = signedState <= 0,
            // 1 to 4: Mozilla signed it, which it does only for what it distributes or reviewed.
            StoreUpdated = signedState >= 1,
        };
    }
}

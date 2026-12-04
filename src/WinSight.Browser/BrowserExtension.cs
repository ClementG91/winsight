namespace WinSight.Browser;

/// <summary>
/// An installed browser extension, read from its on-disk manifest (Chromium family) or from the
/// list the profile keeps (Firefox family).
/// Malicious or over-permissioned extensions are a top supply-chain vector, this is
/// the unit the audit surfaces.
/// </summary>
/// <param name="Browser">Which browser it belongs to (Chrome, Edge, Brave, …).</param>
/// <param name="Id">Extension id (the directory name).</param>
/// <param name="Name">Display name from the manifest (localized when resolvable).</param>
/// <param name="Version">Extension version.</param>
/// <param name="Permissions">Declared API permissions.</param>
/// <param name="HostPermissions">Declared host/match permissions.</param>
/// <param name="Path">Path to the directory holding the manifest.</param>
public sealed record BrowserExtension(
    string Browser,
    string Id,
    string Name,
    string? Version,
    IReadOnlyList<string> Permissions,
    IReadOnlyList<string> HostPermissions,
    string Path)
{
    /// <summary>Where the browser loads it from.</summary>
    public ExtensionLocation Location { get; init; } = ExtensionLocation.Profile;

    /// <summary>
    /// Loaded from a folder rather than installed: it had no store review, and it is how
    /// sideloaders persist (developer mode, <c>--load-extension</c>, or a forged preferences entry).
    /// </summary>
    public bool LoadedFromFolder => Location != ExtensionLocation.Profile;

    /// <summary>
    /// Firefox: its signature is missing or broken. Release Firefox refuses such an extension, so it runs
    /// only where signing was turned off.
    /// </summary>
    public bool Unsigned { get; init; }

    /// <summary>
    /// The extension says it is updated by a browser's own store: a Chromium manifest whose
    /// <c>update_url</c> is the Chrome Web Store, Edge Add-ons or Opera add-ons, or a Firefox add-on
    /// Mozilla signed. Set by the scanner; see <see cref="FromStore"/> for what is concluded from it.
    /// </summary>
    public bool StoreUpdated { get; init; }

    /// <summary>
    /// Installed from a browser's store into the profile, and not unsigned: what the store reviewed
    /// is what runs, and the store can take it down.
    /// </summary>
    /// <remarks>
    /// The manifest is in the user's own profile, so this is a claim, not a proof. It is enough to
    /// grade by: Chrome and Edge disable on Windows an extension in the profile that did not come from
    /// their store or from policy, and keep a hash of each store extension's files. The marker is not
    /// a verdict on the extension itself: a store extension can be malicious or bought and turned.
    /// </remarks>
    public bool FromStore => StoreUpdated && Location == ExtensionLocation.Profile && !Unsigned;

    /// <summary>
    /// Worth the operator's attention: loaded from a folder, unsigned, or with broad reach and not
    /// from a store.
    /// </summary>
    /// <remarks>
    /// Broad reach alone flagged 20 of 27 extensions on a real desktop - ChatGPT, Claude, MetaMask,
    /// every password manager and ad blocker - and a list that flags everything points at nothing.
    /// A store extension with broad reach is still listed, with its permissions and the words
    /// "broad reach"; it is information, not a flag. What a store extension cannot be is the
    /// common sideloading path: a folder, a command line, another program, or a missing signature.
    /// </remarks>
    public bool Notable => LoadedFromFolder || Unsigned || (HighRisk && !FromStore);

    /// <summary>The update channels of the browsers' own stores, by host, over HTTPS only.</summary>
    private static readonly HashSet<string> StoreUpdateHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "clients2.google.com",
        "edge.microsoft.com",
        "extension-updates.opera.com",
    };

    /// <summary>Whether a Chromium manifest's <c>update_url</c> is a browser store's.</summary>
    public static bool IsStoreUpdateUrl(string? updateUrl) =>
        Uri.TryCreate(updateUrl, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.IsDefaultPort
        && string.IsNullOrEmpty(uri.UserInfo)
        && StoreUpdateHosts.Contains(uri.Host);

    /// <summary>
    /// API permissions that grant broad reach over browsing, network or the host — the ones
    /// worth reviewing on an unfamiliar extension.
    /// </summary>
    public static readonly IReadOnlySet<string> HighRiskPermissions = new HashSet<string>(
        StringComparer.OrdinalIgnoreCase)
    {
        "<all_urls>", "tabs", "webRequest", "webRequestBlocking", "declarativeNetRequest",
        "nativeMessaging", "cookies", "history", "downloads", "debugger", "proxy",
        "management", "privacy", "contentSettings", "content_settings", "clipboardRead",
        "bookmarks", "geolocation", "desktopCapture", "pageCapture", "scripting",
    };

    /// <summary>
    /// True when the extension declares a broad-reach API permission or a wildcard host
    /// match, the classic "can read/modify everything you browse" profile.
    /// </summary>
    public bool HighRisk =>
        Permissions.Any(HighRiskPermissions.Contains) ||
        Permissions.Any(IsWildcardHost) ||
        HostPermissions.Any(IsWildcardHost);

    private static bool IsWildcardHost(string host) =>
        host is "<all_urls>" or "*://*/*" or "http://*/*" or "https://*/*" ||
        host.Contains("://*/", StringComparison.Ordinal);
}

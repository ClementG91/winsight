using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace WinSight.NetConfig;

/// <summary>Reads a proxy or script address as Windows writes it. Pure.</summary>
public static partial class ProxyAddress
{
    /// <summary>A proxy can hold a password. It is never shown, exported or sent to anybody.</summary>
    public static string WithoutCredentials(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        // The first takes a password that itself holds an "@" or a "=". The second is for what comes after
        // the server, such as an address in the query of a script.
        return Credentials().Replace(ServerCredentials().Replace(value, "$1***@"), "$1***@");
    }

    /// <summary>
    /// The ports of this computer an address points at: "127.0.0.1:8080", "http=localhost:80;https=…" or
    /// "http://127.0.0.1:9/proxy.pac".
    /// </summary>
    public static IReadOnlyList<int> LocalPorts(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Split([';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(LocalPort)
            .OfType<int>()
            .Distinct()
            .ToList();
    }

    /// <summary>Whether anybody on the way can rewrite the script that chooses the proxy.</summary>
    public static bool IsPlainHttp(string value) =>
        value is not null && value.TrimStart().StartsWith("http://", StringComparison.OrdinalIgnoreCase);

    private static int? LocalPort(string server)
    {
        // "https=host:port" names the traffic the proxy is for, not its own scheme.
        var address = Protocol().Replace(server, string.Empty);
        if (!address.Contains("://", StringComparison.Ordinal))
        {
            address = "http://" + address;
        }
        return Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Port > 0 && IsThisComputer(uri)
            ? uri.Port
            : null;
    }

    private static bool IsThisComputer(Uri uri) =>
        uri.IsLoopback
        || (IPAddress.TryParse(uri.Host.Trim('[', ']'), out var address)
            && (IPAddress.IsLoopback(address)
                || (address.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(address.MapToIPv4()))
                || address.Equals(IPAddress.Any)
                || address.Equals(IPAddress.IPv6Any)));

    [GeneratedRegex(
        @"((?:^|[;\s])(?:(?:https?|ftp|socks)=)?(?:[a-z][a-z0-9+.-]*://)?)[^/;\s?#]*@",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ServerCredentials();

    [GeneratedRegex(@"((?:^|[=;\s]|//))[^/@;=\s]*@", RegexOptions.CultureInvariant)]
    private static partial Regex Credentials();

    [GeneratedRegex("^[a-z]+=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Protocol();
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

using WinSight.Core;

namespace WinSight.Application;

/// <summary>
/// The applications already seen using the network, kept in a file of the user.
/// </summary>
/// <remarks>
/// A program running as that user can add itself here before it connects. That is why this decides what
/// interrupts the operator, and never what the usage report shows.
/// </remarks>
internal sealed class KnownNetworkApps
{
    /// <summary>Years of ordinary use. Past it the oldest are forgotten, and announced again.</summary>
    internal const int MaxApps = 20_000;

    private const int SchemaVersion = 1;
    private const int MaxKeyLength = 1024;
    private const long MaxFileBytes = 32 * 1024 * 1024;

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
    };

    private readonly List<string> _order;
    private readonly HashSet<string> _keys;

    private KnownNetworkApps(DateTimeOffset checkedAt, IEnumerable<string> keys)
    {
        CheckedAt = checkedAt;
        _keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _order = keys.Where(_keys.Add).ToList();
    }

    /// <summary>The end of the last window that was looked at.</summary>
    public DateTimeOffset CheckedAt { get; set; }

    public int Count => _order.Count;

    public static KnownNetworkApps Empty(DateTimeOffset checkedAt) => new(checkedAt, []);

    /// <summary>What was kept, or null when there is nothing usable: the caller then starts over.</summary>
    public static KnownNetworkApps? Load(string path)
    {
        using var file = AutomaticFileAccess.TryAcquireReplaceableRead(path);
        if (file is not { IsDirectory: false } || file.Length > MaxFileBytes)
        {
            return null;
        }
        try
        {
            using var content = file.OpenRead();
            var saved = JsonSerializer.Deserialize<State>(content, Options);
            return saved is { SchemaVersion: SchemaVersion } && !saved.Apps.Any(app => app is null)
                ? new KnownNetworkApps(saved.CheckedAt, saved.Apps)
                : null;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public bool Save(string path) => AtomicFile.TryWrite(
        path, JsonSerializer.SerializeToUtf8Bytes(new State(SchemaVersion, CheckedAt, _order), Options));

    /// <summary>
    /// Whether this is an application already seen. One whose file can no longer be checked is known by
    /// its place, so that a signature that fails once does not announce an old application.
    /// </summary>
    public bool Contains(NetworkApp app) => _keys.Contains(Bounded(app.Key));

    /// <returns>Whether anything was added.</returns>
    public bool Add(NetworkApp app)
    {
        var before = _order.Count;
        foreach (var key in new[] { Bounded(app.Key), Bounded(app.PathKey) })
        {
            if (_keys.Add(key))
            {
                _order.Add(key);
            }
        }
        var added = _order.Count > before;
        if (_order.Count > MaxApps)
        {
            _order.Take(_order.Count - MaxApps).ToList().ForEach(key => _keys.Remove(key));
            _order.RemoveRange(0, _order.Count - MaxApps);
        }
        return added;
    }

    /// <summary>A path can be 32,767 characters long, and somebody else chooses it.</summary>
    private static string Bounded(string key) => key.Length <= MaxKeyLength
        ? key
        : "long|" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key.ToUpperInvariant())));

    private sealed record State(
        [property: JsonRequired] int SchemaVersion,
        [property: JsonRequired] DateTimeOffset CheckedAt,
        IReadOnlyList<string> Apps);
}

using System.Buffers.Binary;
using System.Text;

namespace WinSight.NetConfig;

/// <summary>
/// What one of the binary proxy values says. They hold the settings of each connection, where the readable
/// values beside them hold only the last one written.
/// </summary>
/// <remarks>
/// Windows does not document the layout. It has not changed since Windows 2000: a size, a counter, flags,
/// then strings preceded by their length. Anything that does not fit is refused, never guessed at.
/// </remarks>
internal sealed record ProxyBlob(string? Proxy, string? AutoConfig)
{
    private const int UsesProxy = 2;
    private const int UsesAutoConfig = 4;
    private const int HeaderLength = 12;

    /// <param name="data">The registry value.</param>
    /// <param name="withAutoConfig">
    /// False for WinHTTP, whose value has no script address.
    /// </param>
    public static bool TryParse(ReadOnlySpan<byte> data, bool withAutoConfig, out ProxyBlob blob)
    {
        blob = new ProxyBlob(null, null);
        if (data.Length < HeaderLength)
        {
            return false;
        }
        var flags = BinaryPrimitives.ReadInt32LittleEndian(data[8..]);
        var rest = data[HeaderLength..];
        if (!TryTake(ref rest, out var proxy) || !TryTake(ref rest, out _))
        {
            return false;
        }
        var script = string.Empty;
        if (withAutoConfig && !TryTake(ref rest, out script))
        {
            return false;
        }
        blob = new ProxyBlob(
            (flags & UsesProxy) != 0 && proxy.Length > 0 ? proxy : null,
            (flags & UsesAutoConfig) != 0 && script.Length > 0 ? script : null);
        return true;
    }

    private static bool TryTake(ref ReadOnlySpan<byte> rest, out string text)
    {
        text = string.Empty;
        if (rest.Length < sizeof(int))
        {
            return false;
        }
        var length = BinaryPrimitives.ReadInt32LittleEndian(rest);
        rest = rest[sizeof(int)..];
        if (length < 0 || length > rest.Length)
        {
            return false;
        }
        text = Encoding.Latin1.GetString(rest[..length]).TrimEnd('\0');
        rest = rest[length..];
        return true;
    }
}

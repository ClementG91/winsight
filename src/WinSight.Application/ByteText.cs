using System.Globalization;

namespace WinSight.Application;

/// <summary>A number of bytes as Windows itself shows one: powers of 1024, one decimal.</summary>
public static class ByteText
{
    /// <summary>The units of the command line and MCP; the dashboard supplies translated ones.</summary>
    public static IReadOnlyList<string> EnglishUnits { get; } = ["B", "KB", "MB", "GB", "TB"];

    /// <summary>The amount in the largest unit that leaves at least one.</summary>
    /// <param name="bytes">The amount.</param>
    /// <param name="culture">Writes the number.</param>
    /// <param name="units">Smallest first, each 1024 times the previous one.</param>
    /// <param name="number">How an amount above bytes is written.</param>
    public static string Format(ulong bytes, IFormatProvider culture, IReadOnlyList<string> units, string number = "0.0")
    {
        ArgumentNullException.ThrowIfNull(units);
        var unit = 0;
        var value = (double)bytes;
        // 1023.95 would be rounded to "1024.0" of the smaller unit.
        while (unit + 1 < units.Count && value >= (unit == 0 ? 1024 : 1023.95))
        {
            value /= 1024;
            unit++;
        }
        return $"{value.ToString(unit == 0 ? "0" : number, culture)} {units[unit]}";
    }

    internal static string English(ulong bytes) => Format(bytes, CultureInfo.InvariantCulture, EnglishUnits);
}

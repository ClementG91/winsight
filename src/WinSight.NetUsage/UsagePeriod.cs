namespace WinSight.NetUsage;

/// <summary>A slice of a period: one local day, or one hour.</summary>
public readonly record struct UsageBucket(DateTimeOffset Start, DateTimeOffset End);

/// <summary>
/// The last days up to now, cut where the user's own days start: today counts as one, so "7 days" is
/// today and the six before. A single day is cut by the hour instead.
/// </summary>
public sealed record UsagePeriod
{
    /// <summary>Windows keeps about sixty days, and refuses to look further back.</summary>
    public const int MaxDays = 60;

    /// <summary>Safely under the sixty days Windows refuses.</summary>
    private static readonly TimeSpan LongestWindow = TimeSpan.FromDays(MaxDays) - TimeSpan.FromHours(1);

    private UsagePeriod(bool hourly, IReadOnlyList<UsageBucket> buckets)
    {
        Hourly = hourly;
        Buckets = buckets;
    }

    public bool Hourly { get; }

    /// <summary>Contiguous, oldest first; the last one ends now. Never empty.</summary>
    public IReadOnlyList<UsageBucket> Buckets { get; }

    public DateTimeOffset From => Buckets[0].Start;

    public DateTimeOffset To => Buckets[^1].End;

    public static UsagePeriod Create(int days, DateTimeOffset now, TimeZoneInfo zone)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(days, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(days, MaxDays);
        ArgumentNullException.ThrowIfNull(zone);

        var local = TimeZoneInfo.ConvertTime(now, zone);
        // Exactly at midnight today is empty, and Windows refuses an empty window.
        var end = local.TimeOfDay == TimeSpan.Zero ? local.AddMinutes(1) : local;
        var starts = days == 1
            ? HoursBetween(Midnight(local.Date, zone), end)
            : Enumerable.Range(1 - days, days).Select(offset => Midnight(local.Date.AddDays(offset), zone)).ToList();

        // Sixty calendar days that include the end of summer time are an hour longer.
        // Moved by whole hours, so that Windows' hours still line up with the days that follow.
        var excess = end - starts[0] - LongestWindow;
        if (excess > TimeSpan.Zero)
        {
            starts[0] = starts[0].AddHours(Math.Ceiling(excess.TotalHours));
        }
        return new UsagePeriod(
            days == 1,
            starts.Select((start, index) => new UsageBucket(start, index + 1 < starts.Count ? starts[index + 1] : end))
                .ToList());
    }

    private static List<DateTimeOffset> HoursBetween(DateTimeOffset start, DateTimeOffset end)
    {
        var hours = new List<DateTimeOffset>();
        for (var hour = start; hour < end; hour = hour.AddHours(1))
        {
            hours.Add(hour);
        }
        return hours;
    }

    private static DateTimeOffset Midnight(DateTime day, TimeZoneInfo zone) => new(day, zone.GetUtcOffset(day));
}

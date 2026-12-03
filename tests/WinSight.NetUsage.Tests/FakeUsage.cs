namespace WinSight.NetUsage.Tests;

/// <summary>A connection whose history is a list of dated transfers, so any window can be asked for.</summary>
internal sealed class FakeConnection(params (DateTimeOffset At, string App, ulong Received, ulong Sent)[] transfers)
    : INetworkUsageConnection
{
    private int _appReads;

    public Func<DateTimeOffset, Exception?> AppsFailure { get; init; } = _ => null;

    public Exception? HoursFailure { get; init; }

    public int AppReads => _appReads;

    public async Task<IReadOnlyList<AttributedUsage>> ReadAppsAsync(
        UsageBucket window, CancellationToken cancellationToken)
    {
        await Task.Yield();
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _appReads);
        if (AppsFailure(window.Start) is { } failure)
        {
            throw failure;
        }
        return Within(window.Start, window.End)
            .GroupBy(transfer => transfer.App, StringComparer.Ordinal)
            .Select(app => new AttributedUsage(app.Key, Received(app), Sent(app)))
            .ToList();
    }

    public async Task<IReadOnlyList<UsageAmount>> ReadHoursAsync(
        UsageBucket window, CancellationToken cancellationToken)
    {
        await Task.Yield();
        if (HoursFailure is { } failure)
        {
            throw failure;
        }
        var hours = new List<UsageAmount>();
        for (var start = window.Start; start < window.End; start = start.AddHours(1))
        {
            var hour = Within(start, start.AddHours(1)).ToList();
            hours.Add(new(Received(hour), Sent(hour)));
        }
        return hours;
    }

    private IEnumerable<(DateTimeOffset At, string App, ulong Received, ulong Sent)> Within(
        DateTimeOffset from, DateTimeOffset to) =>
        transfers.Where(transfer => transfer.At >= from && transfer.At < to);

    private static ulong Received(IEnumerable<(DateTimeOffset At, string App, ulong Received, ulong Sent)> some) =>
        some.Aggregate(0UL, (sum, transfer) => sum + transfer.Received);

    private static ulong Sent(IEnumerable<(DateTimeOffset At, string App, ulong Received, ulong Sent)> some) =>
        some.Aggregate(0UL, (sum, transfer) => sum + transfer.Sent);
}

internal sealed class FakeSource(params INetworkUsageConnection[] connections) : INetworkUsageSource
{
    public IReadOnlyList<INetworkUsageConnection> Connections() => connections;
}

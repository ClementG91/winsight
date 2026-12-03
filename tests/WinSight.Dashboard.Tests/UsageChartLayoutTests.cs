using System.Windows;

using WinSight.NetUsage;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>Where each bar, tick and label of the traffic chart goes, without drawing anything.</summary>
public sealed class UsageChartLayoutTests
{
    private const ulong GB = 1024UL * 1024 * 1024;
    private static readonly Rect Plot = new(50, 10, 700, 100);

    private static List<UsagePoint> Points(params (ulong Received, ulong Sent)[] amounts) =>
        amounts.Select((amount, index) =>
        {
            var start = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero).AddDays(index);
            return new UsagePoint(new UsageBucket(start, start.AddDays(1)), new UsageAmount(amount.Received, amount.Sent));
        }).ToList();

    [Theory]
    [InlineData(0UL, new ulong[] { 0 })]
    [InlineData(3UL, new ulong[] { 0, 1, 2, 3 })]
    [InlineData(900UL, new ulong[] { 0, 512, 1024 })]
    [InlineData(7 * GB, new ulong[] { 0, 2 * GB, 4 * GB, 6 * GB, 8 * GB })]
    [InlineData(GB, new ulong[] { 0, GB / 2, GB })]
    public void TicksAreRoundNumbersThatCoverTheLargestValue(ulong largest, ulong[] ticks) =>
        Assert.Equal(ticks, UsageChartLayout.Ticks(largest));

    [Fact]
    public void TheLargestPossibleAmountStillHasTicks() =>
        Assert.True(UsageChartLayout.Ticks(ulong.MaxValue).Count is > 1 and <= 6);

    [Fact]
    public void ReceivedStandsOnTheBaselineAndSentOnReceived()
    {
        var column = Assert.Single(UsageChartLayout.Columns(Points((6 * GB, 2 * GB)), Plot, 8 * GB));

        Assert.Equal(Plot.Bottom, column.Received.Bottom, 3);
        Assert.Equal(75, column.Received.Height, 3);
        Assert.Equal(column.Received.Top - UsageChartLayout.Gap, column.Sent.Bottom, 3);
        Assert.Equal(25, column.Sent.Height, 3);
        Assert.Equal(UsageChartLayout.WidestBar, column.Received.Width, 3);
    }

    /// <summary>Beside a 40 GB day, a 1 MB day must not look like a day without traffic.</summary>
    [Fact]
    public void ASmallAmountIsStillVisibleAndNothingIsDrawnForZero()
    {
        var columns = UsageChartLayout.Columns(Points((40 * GB, 0), (1024, 0), (0, 0)), Plot, 40 * GB);

        Assert.Equal(1, columns[1].Received.Height);
        Assert.True(columns[0].Sent.IsEmpty);
        Assert.True(columns[2].Received.IsEmpty && columns[2].Sent.IsEmpty);
    }

    [Fact]
    public void SixtyColumnsDoNotTouch()
    {
        var columns = UsageChartLayout.Columns(Points(Enumerable.Repeat((GB, GB), 60).ToArray()), Plot, 2 * GB);

        Assert.All(columns.Zip(columns.Skip(1)), pair =>
            Assert.True(pair.Second.Received.Left - pair.First.Received.Right >= UsageChartLayout.Gap - 0.001));
        Assert.Equal(Plot.Right, columns[^1].Slot.Right, 3);
    }

    [Theory]
    [InlineData(51, 0)]
    [InlineData(749, 2)]
    [InlineData(10, null)]
    [InlineData(760, null)]
    public void ThePointerFindsTheColumnItIsIn(double x, int? index) =>
        Assert.Equal(index, UsageChartLayout.ColumnAt(UsageChartLayout.Columns(Points((1, 0), (1, 0), (1, 0)), Plot, 1), x));

    [Theory]
    [InlineData(100, 40, 1)]
    [InlineData(12, 40, 4)]
    [InlineData(30, 40, 2)]
    [InlineData(0, 40, 1)]
    public void LabelsAreSkippedRatherThanOverlapped(double slot, double label, int every) =>
        Assert.Equal(every, UsageChartLayout.LabelEvery(slot, label));
}

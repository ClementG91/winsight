using Xunit;

namespace WinSight.NetUsage.Tests;

/// <summary>The days a report covers, in local time, including the days that are not 24 hours long.</summary>
public sealed class UsagePeriodTests
{
    private static readonly TimeZoneInfo Utc = TimeZoneInfo.Utc;

    /// <summary>France's rules, built here so the test does not depend on the runner's zones.</summary>
    private static readonly TimeZoneInfo Paris = TimeZoneInfo.CreateCustomTimeZone(
        "winsight-test", TimeSpan.FromHours(1), "test", "test", "test summer",
        [
            TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(
                DateTime.MinValue.Date, DateTime.MaxValue.Date, TimeSpan.FromHours(1),
                TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1, 2, 0, 0), 3, 5, DayOfWeek.Sunday),
                TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1, 3, 0, 0), 10, 5, DayOfWeek.Sunday)),
        ]);

    [Fact]
    public void SevenDaysAreTodayAndTheSixBefore()
    {
        var now = new DateTimeOffset(2026, 12, 3, 14, 30, 0, TimeSpan.Zero);

        var period = UsagePeriod.Create(7, now, Utc);

        Assert.False(period.Hourly);
        Assert.Equal(7, period.Buckets.Count);
        Assert.Equal(new DateTimeOffset(2026, 11, 27, 0, 0, 0, TimeSpan.Zero), period.From);
        Assert.Equal(now, period.To);
        Assert.Equal(now, period.Buckets[^1].End);
        Assert.All(period.Buckets.Zip(period.Buckets.Skip(1)), pair => Assert.Equal(pair.First.End, pair.Second.Start));
    }

    [Fact]
    public void OneDayIsTodayByTheHour()
    {
        var period = UsagePeriod.Create(1, new DateTimeOffset(2026, 12, 3, 14, 30, 0, TimeSpan.Zero), Utc);

        Assert.True(period.Hourly);
        Assert.Equal(15, period.Buckets.Count);
        Assert.Equal(TimeSpan.FromMinutes(30), period.Buckets[^1].End - period.Buckets[^1].Start);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    public void AtMidnightThereIsStillSomethingToAsk(int days)
    {
        var midnight = new DateTimeOffset(2026, 12, 3, 0, 0, 0, TimeSpan.Zero);

        var period = UsagePeriod.Create(days, midnight, Utc);

        Assert.Equal(days, period.Buckets.Count);
        Assert.All(period.Buckets, bucket => Assert.True(bucket.Start < bucket.End));
    }

    [Fact]
    public void TheDayTheClocksGoBackHasTwentyFiveHours()
    {
        var now = new DateTimeOffset(2026, 10, 26, 12, 0, 0, TimeSpan.FromHours(1));

        var period = UsagePeriod.Create(2, now, Paris);

        Assert.Equal(TimeSpan.FromHours(25), period.Buckets[0].End - period.Buckets[0].Start);
        Assert.Equal(TimeSpan.FromHours(2), period.Buckets[0].Start.Offset);
        Assert.Equal(TimeSpan.FromHours(1), period.Buckets[1].Start.Offset);
    }

    /// <summary>
    /// Windows refuses a window of sixty days or more. Sixty calendar days across the end of summer
    /// time are longer than that late in the evening, so the first day starts a little late instead of
    /// the whole report failing.
    /// </summary>
    [Fact]
    public void SixtyDaysNeverReachTheLimitWindowsRefuses()
    {
        var now = new DateTimeOffset(2026, 12, 3, 23, 59, 0, TimeSpan.FromHours(1));

        var period = UsagePeriod.Create(60, now, Paris);

        Assert.True(period.To - period.From < TimeSpan.FromDays(60));
        Assert.Equal(60, period.Buckets.Count);
        Assert.Equal(period.From, period.Buckets[0].Start);
        Assert.True(period.Buckets[0].Start < period.Buckets[0].End);
        Assert.Equal(new DateTimeOffset(2026, 10, 5, 2, 0, 0, TimeSpan.FromHours(2)), period.From);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(61)]
    public void DaysOutsideTheHistoryAreRefused(int days) =>
        Assert.Throws<ArgumentOutOfRangeException>(
            () => UsagePeriod.Create(days, new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero), Utc));
}

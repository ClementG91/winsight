using System.Windows;

using WinSight.NetUsage;

namespace WinSight.Dashboard;

/// <summary>One day or hour of the chart. A part without traffic is <see cref="Rect.Empty"/>.</summary>
/// <param name="Slot">The full width and height the column answers the pointer on.</param>
/// <param name="Received">Stands on the baseline.</param>
/// <param name="Sent">Stands on <paramref name="Received"/>.</param>
internal sealed record UsageColumn(Rect Slot, Rect Received, Rect Sent);

/// <summary>The geometry of <see cref="UsageChart"/>, apart from it so it can be tested.</summary>
internal static class UsageChartLayout
{
    /// <summary>Between two touching marks.</summary>
    internal const double Gap = 2;

    internal const double WidestBar = 24;

    private const int MostSteps = 4;
    // Round in units of 1024: two steps of 512 MB read 1 GB, where two of 500 MB read 1000 MB.
    private static readonly int[] Multiples = [1, 2, 5, 10, 20, 50, 100, 200, 512];

    /// <summary>
    /// Zero, then round amounts up to one that covers <paramref name="largest"/>. The last one is the
    /// top of the chart.
    /// </summary>
    internal static IReadOnlyList<ulong> Ticks(ulong largest)
    {
        if (largest == 0)
        {
            return [0];
        }
        var step = Enumerable.Range(0, 7)
            .SelectMany(power => Multiples.Select(multiple => multiple * Math.Pow(1024, power)))
            .First(candidate => largest / candidate <= MostSteps);
        var steps = (int)Math.Ceiling(largest / step);
        // The conversion saturates, which only the last tick of an absurd amount can reach.
        return Enumerable.Range(0, steps + 1).Select(index => (ulong)(index * step)).ToList();
    }

    /// <param name="points">What to draw, in order.</param>
    /// <param name="plot">The area inside the axes.</param>
    /// <param name="top">The amount at the top of <paramref name="plot"/>.</param>
    internal static IReadOnlyList<UsageColumn> Columns(IReadOnlyList<UsagePoint> points, Rect plot, ulong top)
    {
        var slot = plot.Width / Math.Max(points.Count, 1);
        var bar = Math.Max(1, Math.Min(WidestBar, slot - Gap));
        return points.Select((point, index) =>
        {
            var left = plot.Left + (index * slot);
            var x = left + ((slot - bar) / 2);
            var received = Bar(x, plot.Bottom, point.Amount.Received);
            var sent = Bar(x, received.IsEmpty ? plot.Bottom : received.Top - Gap, point.Amount.Sent);
            return new UsageColumn(new Rect(left, plot.Top, slot, plot.Height), received, sent);
        }).ToList();

        Rect Bar(double x, double bottom, ulong amount)
        {
            if (amount == 0 || top == 0)
            {
                return Rect.Empty;
            }
            var height = Math.Max(1, plot.Height * ((double)amount / top));
            return new Rect(x, bottom - height, bar, height);
        }
    }

    internal static int? ColumnAt(IReadOnlyList<UsageColumn> columns, double x)
    {
        for (var index = 0; index < columns.Count; index++)
        {
            if (x >= columns[index].Slot.Left && x < columns[index].Slot.Right)
            {
                return index;
            }
        }
        return null;
    }

    /// <summary>One label in how many columns, so that none runs into the next.</summary>
    internal static int LabelEvery(double slotWidth, double labelWidth) =>
        slotWidth <= 0 ? 1 : Math.Max(1, (int)Math.Ceiling(labelWidth / slotWidth));
}

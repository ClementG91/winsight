using System.Globalization;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;

using WinSight.NetUsage;

namespace WinSight.Dashboard;

/// <summary>How the chart writes an amount on its axis, and the label under a column.</summary>
internal sealed record UsageChartText(Func<ulong, string> Amount, Func<UsageBucket, string> Label);

/// <summary>
/// Received and sent traffic per day or hour, as stacked columns.
/// </summary>
/// <remarks>
/// The values are the results grid's: its day and hour rows are this chart as a table, for a screen
/// reader and for copying. The pointer or the arrow keys pick a column, and the window writes its
/// values in plain text.
/// </remarks>
internal sealed class UsageChart : FrameworkElement
{
    public static readonly DependencyProperty ReceivedBrushProperty = Brush(nameof(ReceivedBrush));
    public static readonly DependencyProperty SentBrushProperty = Brush(nameof(SentBrush));
    public static readonly DependencyProperty LineBrushProperty = Brush(nameof(LineBrush));
    public static readonly DependencyProperty TextBrushProperty = Brush(nameof(TextBrush));

    private const double LabelSize = 11;
    private const double Corner = 4;
    private const double Space = 8;

    private IReadOnlyList<UsagePoint> _points = [];
    private IReadOnlyList<UsageColumn> _columns = [];
    private UsageChartText? _text;
    private int? _current;

    public UsageChart()
    {
        Focusable = true;
        // A pointer between two bars must still reach this element, which draws nothing there.
        ClipToBounds = true;
    }

    /// <summary>The column under the pointer or picked from the keyboard, or null.</summary>
    public event EventHandler<UsagePoint?>? CurrentChanged;

    public System.Windows.Media.Brush? ReceivedBrush
    {
        get => (System.Windows.Media.Brush?)GetValue(ReceivedBrushProperty);
        set => SetValue(ReceivedBrushProperty, value);
    }

    public System.Windows.Media.Brush? SentBrush
    {
        get => (System.Windows.Media.Brush?)GetValue(SentBrushProperty);
        set => SetValue(SentBrushProperty, value);
    }

    public System.Windows.Media.Brush? LineBrush
    {
        get => (System.Windows.Media.Brush?)GetValue(LineBrushProperty);
        set => SetValue(LineBrushProperty, value);
    }

    public System.Windows.Media.Brush? TextBrush
    {
        get => (System.Windows.Media.Brush?)GetValue(TextBrushProperty);
        set => SetValue(TextBrushProperty, value);
    }

    public void Show(IReadOnlyList<UsagePoint> points, UsageChartText text)
    {
        _points = points;
        _text = text;
        // The old columns answer for other points until the next render.
        _columns = [];
        Pick(null);
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext drawingContext)
    {
        // Transparent rather than nothing: an element is only hit where it drew something.
        drawingContext.DrawRectangle(System.Windows.Media.Brushes.Transparent, null, new Rect(RenderSize));
        if (_text is null || _points.Count == 0)
        {
            return;
        }

        var ticks = UsageChartLayout.Ticks(_points.Max(point => point.Amount.Total));
        var amounts = ticks.Select(tick => Text(_text.Amount(tick))).ToList();
        var labels = _points.Select(point => Text(_text.Label(point.Bucket))).ToList();
        var left = amounts.Max(amount => amount.Width) + Space;
        var plot = new Rect(
            left,
            Space,
            Math.Max(0, RenderSize.Width - left),
            Math.Max(0, RenderSize.Height - Space - labels[0].Height - 4));
        _columns = UsageChartLayout.Columns(_points, plot, ticks[^1]);

        var line = new System.Windows.Media.Pen(LineBrush, 1);
        for (var index = 0; index < ticks.Count; index++)
        {
            var y = Math.Round(plot.Bottom - (ticks[^1] == 0 ? 0 : plot.Height * ((double)ticks[index] / ticks[^1]))) + 0.5;
            drawingContext.DrawLine(line, new System.Windows.Point(plot.Left, y), new System.Windows.Point(plot.Right, y));
            drawingContext.DrawText(
                amounts[index],
                new System.Windows.Point(left - Space - amounts[index].Width, y - (amounts[index].Height / 2)));
        }

        var every = UsageChartLayout.LabelEvery(_columns[0].Slot.Width, labels.Max(label => label.Width) + Space);
        for (var index = 0; index < _columns.Count; index++)
        {
            var column = _columns[index];
            if (index == _current)
            {
                // An outline, not a tint: it survives high contrast, where there is no spare colour.
                drawingContext.DrawRectangle(null, new System.Windows.Media.Pen(TextBrush, 1), column.Slot);
            }
            DrawBar(drawingContext, ReceivedBrush, column.Received, rounded: column.Sent.IsEmpty);
            DrawBar(drawingContext, SentBrush, column.Sent, rounded: true);
            if (index % every == 0)
            {
                var x = column.Slot.Left + ((column.Slot.Width - labels[index].Width) / 2);
                drawingContext.DrawText(
                    labels[index],
                    new System.Windows.Point(
                        Math.Clamp(x, 0, Math.Max(0, RenderSize.Width - labels[index].Width)), plot.Bottom + 4));
            }
        }
    }

    protected override void OnMouseMove(System.Windows.Input.MouseEventArgs e)
    {
        base.OnMouseMove(e);
        Pick(UsageChartLayout.ColumnAt(_columns, e.GetPosition(this).X));
    }

    protected override void OnMouseLeave(System.Windows.Input.MouseEventArgs e)
    {
        base.OnMouseLeave(e);
        Pick(null);
    }

    protected override void OnLostKeyboardFocus(KeyboardFocusChangedEventArgs e)
    {
        base.OnLostKeyboardFocus(e);
        Pick(null);
    }

    protected override void OnKeyDown(System.Windows.Input.KeyEventArgs e)
    {
        base.OnKeyDown(e);
        var last = _points.Count - 1;
        int? picked = e.Key switch
        {
            _ when last < 0 => null,
            Key.Left => Math.Max(0, (_current ?? last + 1) - 1),
            Key.Right => Math.Min(last, (_current ?? -1) + 1),
            Key.Home => 0,
            Key.End => last,
            _ => null,
        };
        if (picked is not null)
        {
            Pick(picked);
            e.Handled = true;
        }
    }

    protected override AutomationPeer OnCreateAutomationPeer() => new Peer(this);

    private void Pick(int? index)
    {
        if (index == _current)
        {
            return;
        }
        _current = index;
        InvalidateVisual();
        CurrentChanged?.Invoke(this, index is { } picked ? _points[picked] : null);
    }

    /// <summary>Square on what it stands on, round at the end that carries the value.</summary>
    private static void DrawBar(DrawingContext context, System.Windows.Media.Brush? brush, Rect bar, bool rounded)
    {
        if (bar.IsEmpty)
        {
            return;
        }
        var corner = rounded ? Math.Min(Corner, Math.Min(bar.Width / 2, bar.Height)) : 0;
        if (corner < 1)
        {
            context.DrawRectangle(brush, null, bar);
            return;
        }
        var size = new System.Windows.Size(corner, corner);
        var shape = new StreamGeometry();
        using (var outline = shape.Open())
        {
            outline.BeginFigure(bar.BottomLeft, isFilled: true, isClosed: true);
            outline.LineTo(new System.Windows.Point(bar.Left, bar.Top + corner), false, false);
            outline.ArcTo(new System.Windows.Point(bar.Left + corner, bar.Top), size, 0, false, SweepDirection.Clockwise, false, false);
            outline.LineTo(new System.Windows.Point(bar.Right - corner, bar.Top), false, false);
            outline.ArcTo(new System.Windows.Point(bar.Right, bar.Top + corner), size, 0, false, SweepDirection.Clockwise, false, false);
            outline.LineTo(bar.BottomRight, false, false);
        }
        shape.Freeze();
        context.DrawGeometry(brush, null, shape);
    }

    private FormattedText Text(string text) => new(
        text,
        CultureInfo.CurrentUICulture,
        System.Windows.FlowDirection.LeftToRight,
        new Typeface(TextElement.GetFontFamily(this), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal),
        LabelSize,
        TextBrush,
        VisualTreeHelper.GetDpi(this).PixelsPerDip);

    private static DependencyProperty Brush(string name) => DependencyProperty.Register(
        name,
        typeof(System.Windows.Media.Brush),
        typeof(UsageChart),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    private sealed class Peer(UsageChart owner) : FrameworkElementAutomationPeer(owner)
    {
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Image;

        protected override string GetClassNameCore() => nameof(UsageChart);
    }
}

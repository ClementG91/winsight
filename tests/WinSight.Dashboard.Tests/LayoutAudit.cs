using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace WinSight.Dashboard.Tests;

/// <summary>
/// Finds what a person would call broken in a window: cut text, controls off the edge, and controls
/// drawn over one another.
/// </summary>
internal static class LayoutAudit
{
    private const double Tolerance = 1.0;

    /// <summary>Set to a folder to keep a picture of every audited window.</summary>
    private const string PicturesVariable = "WINSIGHT_LAYOUT_PICTURES";

    public static IReadOnlyList<string> Problems(Window window)
    {
        var root = (FrameworkElement)window.Content;
        var problems = new List<string>();
        var controls = new List<(FrameworkElement Element, Rect Bounds)>();
        // Not its own size: content too large for the window is given all it asks for, then cut.
        var slot = LayoutInformation.GetLayoutSlot(root);
        var area = new Rect(0, 0, slot.Width - root.Margin.Left - root.Margin.Right, slot.Height - root.Margin.Top - root.Margin.Bottom);
        Visit(root, area, area, inControl: false);

        for (var i = 0; i < controls.Count; i++)
        {
            for (var j = i + 1; j < controls.Count; j++)
            {
                var overlap = Rect.Intersect(controls[i].Bounds, controls[j].Bounds);
                if (!overlap.IsEmpty && overlap.Width > Tolerance && overlap.Height > Tolerance)
                {
                    problems.Add($"{Describe(controls[i].Element)} overlaps {Describe(controls[j].Element)}");
                }
            }
        }
        return problems;

        // "reachable" is where a control may be, scrolling included; "shown" is what is drawn right now.
        void Visit(DependencyObject parent, Rect reachable, Rect shown, bool inControl)
        {
            for (var i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
            {
                if (VisualTreeHelper.GetChild(parent, i) is not FrameworkElement element
                    || !element.IsVisible || element.ActualWidth <= 0 || element.ActualHeight <= 0)
                {
                    continue;
                }
                // Scroll bars and column grips lie over the edges of what they act on, by design, and a
                // table ends with an empty header that fills the width.
                if (element is ScrollBar or Thumb or GridSplitter || element.Name == "PART_FillerColumnHeader")
                {
                    continue;
                }
                var bounds = element.TransformToAncestor(root).TransformBounds(new Rect(element.RenderSize));
                var (childReachable, childShown) = element is ScrollContentPresenter presenter
                    ? (Scrollable(reachable, bounds, presenter), Rect.Intersect(shown, bounds))
                    : (reachable, shown);

                if (element is TextBlock text && !string.IsNullOrWhiteSpace(text.Text))
                {
                    CheckText(text, bounds, reachable);
                    if (!inControl)
                    {
                        controls.Add((element, Rect.Intersect(bounds, shown)));
                    }
                }
                var isControl = element is ButtonBase or ComboBox or TextBoxBase or PasswordBox;
                if (isControl && !inControl)
                {
                    CheckInside(element, bounds, reachable);
                    controls.Add((element, Rect.Intersect(bounds, shown)));
                }
                Visit(element, childReachable, childShown, inControl || isControl);
            }
        }

        void CheckText(TextBlock text, Rect bounds, Rect visible)
        {
            CheckInside(text, bounds, visible);
            if (LayoutInformation.GetLayoutClip(text) is not null)
            {
                problems.Add($"cut text: {Describe(text)}");
            }
            else if (text.TextTrimming != TextTrimming.None && text.TextWrapping == TextWrapping.NoWrap
                     && text.ToolTip is null && Width(text) > text.ActualWidth + Tolerance)
            {
                problems.Add($"shortened without a tooltip: {Describe(text)}");
            }
        }

        void CheckInside(FrameworkElement element, Rect bounds, Rect visible)
        {
            if (bounds.Left < visible.Left - Tolerance || bounds.Right > visible.Right + Tolerance
                || bounds.Top < visible.Top - Tolerance || bounds.Bottom > visible.Bottom + Tolerance)
            {
                problems.Add(string.Create(CultureInfo.InvariantCulture,
                    $"outside its area: {Describe(element)} at {bounds:0} in {visible:0}"));
            }
        }
    }

    /// <summary>What can be scrolled to counts as reachable; the other direction does not.</summary>
    private static Rect Scrollable(Rect visible, Rect bounds, ScrollContentPresenter presenter)
    {
        var area = Rect.Intersect(visible, bounds);
        if (area.IsEmpty)
        {
            return new Rect(double.NegativeInfinity, double.NegativeInfinity, double.PositiveInfinity, double.PositiveInfinity);
        }
        const double far = 1_000_000;
        // A list that scrolls by row has no scroll owner on its presenter.
        var viewer = presenter.ScrollOwner ?? presenter.TemplatedParent as ScrollViewer;
        var x = viewer?.ComputedHorizontalScrollBarVisibility == Visibility.Visible;
        var y = viewer?.ComputedVerticalScrollBarVisibility == Visibility.Visible;
        return new Rect(
            x ? -far : area.Left, y ? -far : area.Top, x ? 2 * far : area.Width, y ? 2 * far : area.Height);
    }

    private static double Width(TextBlock text) => new FormattedText(
        text.Text, CultureInfo.CurrentUICulture, text.FlowDirection,
        new Typeface(text.FontFamily, text.FontStyle, text.FontWeight, text.FontStretch),
        text.FontSize, text.Foreground, VisualTreeHelper.GetDpi(text).PixelsPerDip).WidthIncludingTrailingWhitespace;

    /// <summary>Every text block drawn inside an element.</summary>
    public static IEnumerable<TextBlock> Texts(DependencyObject parent) =>
        Enumerable.Range(0, VisualTreeHelper.GetChildrenCount(parent))
            .Select(index => VisualTreeHelper.GetChild(parent, index))
            .SelectMany(child => child is TextBlock text ? [text] : Texts(child));

    private static string Describe(FrameworkElement element)
    {
        var content = element switch
        {
            TextBlock text => text.Text,
            ContentControl { Content: string label } => label,
            _ => string.Empty,
        };
        return $"{element.GetType().Name} {element.Name} \"{(content.Length > 60 ? content[..60] + "…" : content)}\"";
    }

    public static void Picture(Window window, string name, double scale = 1)
    {
        if (Environment.GetEnvironmentVariable(PicturesVariable) is not { Length: > 0 } folder)
        {
            return;
        }
        var content = (FrameworkElement)window.Content;
        var size = new Size(content.ActualWidth + content.Margin.Left + content.Margin.Right,
            content.ActualHeight + content.Margin.Top + content.Margin.Bottom);
        var picture = new DrawingVisual();
        using (var drawing = picture.RenderOpen())
        {
            drawing.DrawRectangle(window.Background, null, new Rect(size));
            drawing.DrawRectangle(
                new VisualBrush(content)
                {
                    ViewboxUnits = BrushMappingMode.Absolute,
                    Viewbox = new Rect(content.Margin.Left, content.Margin.Top, content.ActualWidth, content.ActualHeight),
                },
                null, new Rect(content.Margin.Left, content.Margin.Top, content.ActualWidth, content.ActualHeight));
        }
        var bitmap = new RenderTargetBitmap(
            (int)Math.Ceiling(size.Width * scale), (int)Math.Ceiling(size.Height * scale), 96 * scale, 96 * scale, PixelFormats.Pbgra32);
        bitmap.Render(picture);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(folder);
        using var file = File.Create(Path.Combine(folder, name + ".png"));
        encoder.Save(file);
    }
}

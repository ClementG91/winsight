using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

using Size = System.Windows.Size;

namespace WinSight.Dashboard;

/// <summary>
/// Gives the results list the height the page has left instead of the height of every row.
/// </summary>
/// <remarks>
/// The page scrolls when the window is small, and a scrolling page offers its content unlimited height.
/// A list accepts it: it drew every row, ten thousand for the loaded modules, and pushed the actions
/// for the selected row below all of them. Here the list asks for its minimum, takes what is left, and
/// scrolls on its own.
/// </remarks>
public sealed class ResultsArea : Decorator
{
    private bool _fitting;

    protected override Size MeasureOverride(Size constraint)
    {
        if (Child is null)
        {
            return default;
        }
        var height = double.IsInfinity(constraint.Height) ? MinHeight : constraint.Height;
        Child.Measure(new Size(constraint.Width, height));
        return new Size(Child.DesiredSize.Width, Math.Min(Child.DesiredSize.Height, height));
    }

    protected override Size ArrangeOverride(Size arrangeSize)
    {
        // Measured again for the real height, or a virtualizing list would only create the rows of the first.
        _fitting = true;
        try
        {
            Child?.Measure(arrangeSize);
        }
        finally
        {
            _fitting = false;
        }
        Child?.Arrange(new Rect(arrangeSize));
        return arrangeSize;
    }

    /// <summary>The second measure is ours: asking the page for a new layout because of it would never end.</summary>
    protected override void OnChildDesiredSizeChanged(UIElement child)
    {
        if (!_fitting)
        {
            base.OnChildDesiredSizeChanged(child);
        }
    }

    /// <summary>Hands the wheel to the page once the list has nothing more to show that way.</summary>
    protected override void OnPreviewMouseWheel(MouseWheelEventArgs e)
    {
        base.OnPreviewMouseWheel(e);
        if (e.Handled || Parent is not UIElement page || FindScroller(Child) is not { } list)
        {
            return;
        }
        var finished = e.Delta > 0 ? list.VerticalOffset <= 0 : list.VerticalOffset >= list.ScrollableHeight;
        if (finished)
        {
            e.Handled = true;
            page.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta)
            {
                RoutedEvent = MouseWheelEvent,
                Source = this,
            });
        }
    }

    private static ScrollViewer? FindScroller(DependencyObject? parent)
    {
        for (var i = 0; parent is not null && i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            if ((child as ScrollViewer ?? FindScroller(child)) is { } found)
            {
                return found;
            }
        }
        return null;
    }
}

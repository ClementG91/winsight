using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace WinSight.Dashboard;

/// <summary>
/// The list of checks: which page is shown, and where the list goes when the window is narrow.
/// </summary>
public partial class MainWindow
{
    /// <summary>Below this width the page needs the room of the list, which then opens over it.</summary>
    internal const double CompactWidth = 900;

    /// <summary>Below this width the header keeps the logo and drops the name, which the title bar shows.</summary>
    private const double NameWidth = 790;

    private ToolNavigation _navigation;
    private double _navigationWidth;
    private bool _compact;

    /// <summary>The check whose page is shown. There always is one.</summary>
    private DashboardTool CurrentTool => _navigation.Current.Tool;

    [MemberNotNull(nameof(_navigation))]
    private void InitializeNavigation()
    {
        _navigation = new ToolNavigation();
        _navigationWidth = NavigationColumn.Width.Value;
        ToolPicker.ItemsSource = _navigation.Groups;
        SizeChanged += (_, e) => ApplyWidth(e.NewSize.Width);
        PreviewKeyDown += CloseOverlayOnEscape;
        PreviewMouseDown += CloseOverlayOnOutsideClick;
        Text.PropertyChanged += OnLanguageChanged;
        ShowToolContext(CurrentTool);
    }

    /// <summary>Shows the page of a check, whoever asked for it.</summary>
    internal void SelectTool(DashboardTool tool)
    {
        if (_navigation.Select(tool))
        {
            ShowToolContext(CurrentTool);
        }
    }

    private void ToolPicker_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        // The keyboard also stops on groups: the page stays until a check is reached.
        if (e.NewValue is ToolEntry entry && !ReferenceEquals(entry, _navigation.Current))
        {
            SelectTool(entry.Tool);
        }
    }

    /// <summary>Choosing a check closes the list opened over the page, the one already shown included.</summary>
    private void ToolPicker_PreviewMouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (_compact && (e.OriginalSource as FrameworkElement)?.DataContext is ToolEntry)
        {
            ShowNavigation(visible: false);
        }
    }

    private void ToolPicker_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key is not (Key.Enter or Key.Space))
        {
            return;
        }
        if (ToolPicker.SelectedItem is ToolGroup group)
        {
            group.IsExpanded = !group.IsExpanded;
            e.Handled = true;
        }
        else if (_compact)
        {
            ShowNavigation(visible: false);
            e.Handled = true;
        }
    }

    private void ApplyWidth(double width)
    {
        ProductName.Visibility = width < NameWidth ? Visibility.Collapsed : Visibility.Visible;
        var compact = width < CompactWidth;
        if (compact == _compact)
        {
            return;
        }
        _compact = compact;
        NavigationColumn.Width = new GridLength(compact ? 0 : _navigationWidth);
        NavigationButton.Visibility = compact ? Visibility.Visible : Visibility.Collapsed;
        Tagline.Visibility = compact ? Visibility.Collapsed : Visibility.Visible;
        ShowNavigation(visible: !compact);
    }

    private void NavigationButton_Click(object sender, RoutedEventArgs e)
    {
        ShowNavigation(NavigationPanel.Visibility != Visibility.Visible);
        if (NavigationPanel.Visibility == Visibility.Visible)
        {
            _ = ToolPicker.Focus();
        }
    }

    private void ShowNavigation(bool visible) =>
        NavigationPanel.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;

    private bool OverlayIsOpen => _compact && NavigationPanel.Visibility == Visibility.Visible;

    private void CloseOverlayOnEscape(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Escape && OverlayIsOpen)
        {
            ShowNavigation(visible: false);
            _ = NavigationButton.Focus();
            e.Handled = true;
        }
    }

    private void CloseOverlayOnOutsideClick(object sender, MouseButtonEventArgs e)
    {
        // The button closes it itself: doing it here too would reopen it.
        if (OverlayIsOpen && !NavigationPanel.IsMouseOver && !NavigationButton.IsMouseOver)
        {
            ShowNavigation(visible: false);
        }
    }

    /// <summary>Rebuilds every text that is not a binding. The results are kept.</summary>
    private void OnLanguageChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(LocalizationManager.CurrentCode) || _disposed)
        {
            return;
        }
        DashboardTools.Reload();
        var previous = _navigation;
        _navigation = new ToolNavigation();
        _navigation.Resume(previous);
        ToolPicker.ItemsSource = _navigation.Groups;
        RefreshTrayText();
        RefreshProtectionHealth();
        ShowToolContext(CurrentTool);
    }
}

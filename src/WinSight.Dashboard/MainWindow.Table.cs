using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

using DataGridCell = System.Windows.Controls.DataGridCell;
using KeyEventArgs = System.Windows.Input.KeyEventArgs;

namespace WinSight.Dashboard;

/// <summary>The results table with the keyboard: Tab enters and leaves it, the arrows move in it.</summary>
/// <remarks>
/// Left alone, a WPF table keeps Tab for itself: it walks every cell and takes the selection along, so the
/// buttons that act on the selected row could only be reached with its last row selected. The cells are
/// therefore no stops for Tab (Styles/Table.xaml); the table is, and passes the focus on to a row.
/// </remarks>
public partial class MainWindow
{
    /// <summary>Backwards from a row, the table itself would be an extra stop where nothing shows.</summary>
    private void ResultsGrid_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Tab && Keyboard.Modifiers == ModifierKeys.Shift)
        {
            e.Handled = ResultsGrid.MoveFocus(new TraversalRequest(FocusNavigationDirection.Previous));
        }
    }

    /// <summary>
    /// Goes to the selected row, the one the buttons act on, or to the first one. A mouse already points at
    /// its own row.
    /// </summary>
    private void ResultsGrid_GotKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
    {
        var cameFromOutside = e.OldFocus is not Visual previous || !ResultsGrid.IsAncestorOf(previous);
        if (!cameFromOutside
            || ResultsGrid.Items.Count == 0
            || Mouse.LeftButton == MouseButtonState.Pressed
            || Mouse.RightButton == MouseButtonState.Pressed)
        {
            return;
        }
        var row = ResultsGrid.SelectedItem ?? ResultsGrid.Items[0];
        ResultsGrid.ScrollIntoView(row);
        ResultsGrid.UpdateLayout();
        if (ResultsGrid.Columns[0].GetCellContent(row)?.Parent is DataGridCell cell)
        {
            _ = cell.Focus();
        }
    }
}

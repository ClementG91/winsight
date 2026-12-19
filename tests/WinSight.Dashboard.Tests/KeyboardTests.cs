using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>The window has to be usable without a mouse.</summary>
[Collection(DashboardUiCollection.Name)]
public sealed class KeyboardTests(DashboardUi ui)
{
    /// <summary>
    /// The table is one stop. By default Tab walks every cell of a WPF table and moves the selection with
    /// it, so the buttons under the table could only ever act on its last row.
    /// </summary>
    [Fact]
    public void TabGoesFromTheSelectedRowToItsButtonsAndBack() => ui.Run(() =>
    {
        using var window = Show("persistence", 1200, 820);
        window.ResultsGrid.SelectedIndex = 3;
        window.ResultsGrid.ScrollIntoView(window.ResultsGrid.SelectedItem);
        DashboardUi.Settle();
        _ = window.ExportButton.Focus();

        Press(Key.Tab, window);
        Assert.Equal("ResultsGrid row 3", Where(window));
        Press(Key.Tab, window);

        Assert.Equal(nameof(window.CopyButton), Where(window));
        Assert.Equal(3, window.ResultsGrid.SelectedIndex);

        Press(Key.Tab, window, shift: true);
        Assert.Equal("ResultsGrid row 3", Where(window));
        Press(Key.Tab, window, shift: true);
        Assert.Equal(nameof(window.ExportButton), Where(window));

        Press(Key.Tab, window);
        Press(Key.Up, window);
        Assert.Equal("ResultsGrid row 2", Where(window));
        Assert.Equal(2, window.ResultsGrid.SelectedIndex);
    });

    /// <summary>In the order a person reads the window, with nothing left out.</summary>
    [Theory]
    [InlineData("persistence", 1200, 820, "RansomwareProtection SettingsButton ToolPicker ScanButton WindowsToolButton FlaggedOnly ExportButton ResultsGrid CopyButton BlockOutboundButton")]
    [InlineData("outbound-firewall", 1200, 820, "RansomwareProtection SettingsButton ToolPicker ScanButton WindowsToolButton FirewallEnableEnforcementButton FirewallEmergencyButton FirewallBlockAppButton FlaggedOnly ExportButton ResultsGrid CopyButton")]
    [InlineData("persistence", 660, 440, "NavigationButton RansomwareProtection SettingsButton ScanButton WindowsToolButton FlaggedOnly ExportButton ResultsGrid CopyButton BlockOutboundButton")]
    public void TabVisitsEveryControlInReadingOrder(string command, double width, double height, string expected) => ui.Run(() =>
    {
        using var window = Show(command, width, height);
        window.ResultsGrid.SelectedIndex = 0;
        DashboardUi.Settle();
        var stops = expected.Split(' ');
        _ = ((UIElement)window.FindName(stops[^1])).Focus();

        var visited = new List<string>();
        foreach (var _ in stops)
        {
            Press(Key.Tab, window);
            visited.Add(Where(window).Split(' ')[0]);
        }

        Assert.Equal(stops, visited);
    });

    /// <summary>Every dialog, and the choice that changes nothing on both Enter and Escape.</summary>
    [Fact]
    public void TabReachesEveryButtonOfADialogAndEscapeIsAlwaysSafe() => ui.Run(() =>
    {
        var root = Directory.CreateTempSubdirectory("winsight-keyboard-").FullName;
        try
        {
            foreach (var (name, open) in DialogLayoutTests.Dialogs(root))
            {
                var window = open();
                window.WindowStartupLocation = WindowStartupLocation.Manual;
                (window.Left, window.Top, window.ShowActivated) = (-9000, 0, false);
                window.Show();
                DashboardUi.Settle();
                var controls = Controls(window).ToArray();
                _ = controls[0].Focus();
                var visited = new HashSet<IInputElement>();
                for (var i = 0; i < controls.Length + 3; i++)
                {
                    Press(Key.Tab, window);
                    _ = visited.Add(Keyboard.FocusedElement);
                }

                Assert.True(controls.All(visited.Contains),
                    $"{name}: Tab never reaches {string.Join(", ", controls.Where(c => !visited.Contains(c)).Select(c => c.Name))}");
                Assert.Single(controls.OfType<Button>(), button => button.IsCancel);
                if (window is RansomwareWindow ransomware)
                {
                    ransomware.ForceClose();
                }
                else
                {
                    window.Close();
                }
            }
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    });

    private static IEnumerable<Control> Controls(DependencyObject parent)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            if (child is Control { IsVisible: true, IsEnabled: true, Focusable: true, IsTabStop: true } control
                and (ButtonBase or TextBoxBase or PasswordBox or ComboBox))
            {
                yield return control;
            }
            foreach (var inner in Controls(child))
            {
                yield return inner;
            }
        }
    }

    private static MainWindow Show(string command, double width, double height)
    {
        var window = DashboardWindowTests.Open(width, height);
        var tool = DashboardTools.ForCommand(command)!;
        window.SelectTool(tool);
        DashboardWindowTests.Fill(window, tool);
        DashboardUi.Settle();
        return window;
    }

    /// <summary>Through the input system, so the table's own handling of the key takes part.</summary>
    private static void Press(Key key, Window window, bool shift = false)
    {
        var keys = new byte[256];
        Assert.True(NativeMethods.GetKeyboardState(keys));
        var held = (byte[])keys.Clone();
        held[VirtualKeyShift] = held[VirtualKeyLeftShift] = shift ? KeyDown : (byte)0;
        // This thread's view of the keyboard only: nothing is typed on the computer.
        Assert.True(NativeMethods.SetKeyboardState(held));
        try
        {
            _ = InputManager.Current.ProcessInput(
                new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window)!, Environment.TickCount, key)
                {
                    RoutedEvent = Keyboard.PreviewKeyDownEvent,
                });
        }
        finally
        {
            Assert.True(NativeMethods.SetKeyboardState(keys));
        }
        DashboardUi.Settle();
    }

    private const int VirtualKeyShift = 0x10;
    private const int VirtualKeyLeftShift = 0xA0;
    private const byte KeyDown = 0x80;

    private static class NativeMethods
    {
        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetKeyboardState([Out] byte[] keys);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetKeyboardState(byte[] keys);
    }

    private static string Where(MainWindow window) => Keyboard.FocusedElement switch
    {
        DataGridCell cell => $"ResultsGrid row {window.ResultsGrid.Items.IndexOf(cell.DataContext)}",
        TreeViewItem => nameof(window.ToolPicker),
        FrameworkElement element => element.Name,
        var other => other?.ToString() ?? "nothing",
    };
}

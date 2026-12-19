using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;

using WinSight.Reporting;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>
/// The main window as a person meets it: every page in every language, from the smallest window to a
/// large one, with nothing cut, out of reach or drawn over something else.
/// </summary>
[Collection(DashboardUiCollection.Name)]
public sealed class DashboardWindowTests(DashboardUi ui)
{
    private static readonly string[] Languages = ["en", "fr", "es"];

    /// <summary>The smallest window, a 1366 x 768 laptop at 125 %, and the preferred size.</summary>
    private static readonly (int Width, int Height)[] Sizes = [(660, 440), (960, 620), (1200, 820)];

    private static readonly DashboardTool Persistence = DashboardTools.ForCommand("persistence")!;

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void EveryPageIsReadableAndReachable(string language) => ui.Run(() =>
    {
        LocalizationManager.Instance.SetCulture(language);
        var problems = new List<string>();
        foreach (var (width, height) in Sizes)
        {
            using var window = Open(width, height);
            foreach (var tool in DashboardTools.All)
            {
                var page = $"main-{language}-{width}-{tool.Command}";
                window.SelectTool(tool);
                Assert.Equal(tool.Label, window.SelectedToolTitle.Text);
                Audit(window, page + "-empty", problems);

                Fill(window, tool);
                Audit(window, page, problems);

                if (window.ResultsGrid.HasItems)
                {
                    window.ResultsGrid.SelectedIndex = 0;
                    window.RightContentScroller.ScrollToEnd();
                    Audit(window, page + "-selected", problems);
                    window.RightContentScroller.ScrollToTop();
                }
            }
            window.ExitForSmokeTest();
        }
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems.Distinct()));
    });

    [Fact]
    public void ARunningAnalysisIsReadableToo() => ui.Run(() =>
    {
        var problems = new List<string>();
        foreach (var language in Languages)
        {
            LocalizationManager.Instance.SetCulture(language);
            using var window = Open(660, 440);
            window.ProgressPanel.Visibility = Visibility.Visible;
            window.CancelButton.Visibility = Visibility.Visible;
            window.ScanProgressBar.Value = 52;
            window.ProgressText.Text = LocalizationManager.Instance.Format(
                "ProgressFormat", 12, 23, DashboardTools.ForCommand("av-history")!.Label);
            Audit(window, $"main-{language}-660-progress", problems);
            window.ExitForSmokeTest();
        }
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    });

    [Fact]
    public void InANarrowWindowTheListOpensOverThePageAndClosesWithEscape() => ui.Run(() =>
    {
        using var window = Open(760, 560);
        Assert.Equal(Visibility.Visible, window.NavigationButton.Visibility);
        Assert.Equal(Visibility.Collapsed, window.NavigationPanel.Visibility);

        Click(window.NavigationButton);
        Assert.Equal(Visibility.Visible, window.NavigationPanel.Visibility);
        LayoutAudit.Picture(window, "main-760-navigation");
        Assert.Null(LayoutInformation.GetLayoutClip(window.NavigationPanel));
        var onIt = window.ToolPicker.TranslatePoint(new Point(40, 20), window);
        Assert.True(window.NavigationPanel.IsAncestorOf((DependencyObject)window.InputHitTest(onIt)), "The page covers the list.");

        Press(window, window.ToolPicker, Key.Escape);
        Assert.Equal(Visibility.Collapsed, window.NavigationPanel.Visibility);

        // A click on a group only folds it; a click on a check, the one already shown included, shows its page.
        Click(window.NavigationButton);
        ReleaseMouseOn(window.ToolPicker, entry => entry is ToolGroup);
        Assert.Equal(Visibility.Visible, window.NavigationPanel.Visibility);
        ReleaseMouseOn(window.ToolPicker, entry => entry is ToolEntry { IsCurrent: true });
        Assert.Equal(Visibility.Collapsed, window.NavigationPanel.Visibility);

        window.Width = 1200;
        DashboardUi.Settle();
        Assert.Equal(Visibility.Collapsed, window.NavigationButton.Visibility);
        Assert.Equal(Visibility.Visible, window.NavigationPanel.Visibility);
        window.ExitForSmokeTest();
    });

    [Fact]
    public void TheKeyboardFoldsAGroupWithoutLeavingThePage() => ui.Run(() =>
    {
        using var window = Open(1200, 820);
        var title = window.SelectedToolTitle.Text;
        var group = Assert.IsType<ToolGroup>(window.ToolPicker.Items[1]);
        group.IsSelected = true;
        DashboardUi.Settle();

        Assert.Equal(title, window.SelectedToolTitle.Text);
        Press(window, window.ToolPicker, Key.Enter);
        Assert.True(group.IsExpanded);
        Press(window, window.ToolPicker, Key.Space);
        Assert.False(group.IsExpanded);

        group.IsExpanded = true;
        group.Tools[0].IsSelected = true;
        DashboardUi.Settle();
        Assert.Equal(group.Tools[0].Label, window.SelectedToolTitle.Text);
        window.ExitForSmokeTest();
    });

    [Fact]
    public void ChangingTheLanguageTranslatesEverythingAndKeepsThePageAndItsResults() => ui.Run(() =>
    {
        LocalizationManager.Instance.SetCulture("en");
        using var window = Open(1200, 820);
        window.SelectTool(Persistence);
        Fill(window, Persistence);
        var english = (window.SelectedToolTitle.Text, window.SummaryText.Text, window.ProtectionHealthText.Text,
            ((ToolGroup)window.ToolPicker.Items[1]!).Label);

        LocalizationManager.Instance.SetCulture("es");
        DashboardUi.Settle();

        Assert.NotEqual(english.Item1, window.SelectedToolTitle.Text);
        Assert.NotEqual(english.Item2, window.SummaryText.Text);
        Assert.NotEqual(english.Item3, window.ProtectionHealthText.Text);
        Assert.NotEqual(english.Item4, ((ToolGroup)window.ToolPicker.Items[1]!).Label);
        Assert.True(window.ResultsGrid.HasItems);
        Assert.Equal(DashboardTools.ForCommand("persistence")!.Label, window.SelectedToolTitle.Text);
        window.ExitForSmokeTest();
    });

    /// <summary>
    /// The list used to grow to the height of all its rows: every loaded module was drawn, and the
    /// actions for the selected one sat below the last.
    /// </summary>
    [Fact]
    public void ALongListScrollsInsideItsAreaAndDrawsOnlyWhatShows() => ui.Run(() =>
    {
        using var window = Open(960, 620);
        var modules = DashboardTools.ForCommand("modules")!;
        window.SelectTool(modules);
        window.ReportCache.Store(
            [new ToolReport(modules.ReportName, "sample", [.. Enumerable.Range(0, 5000)
                .Select(index => new ReportItem(Severity.Notable, $"module {index}", "detail", new Dictionary<string, string?>()))])],
            flaggedOnly: true);
        Refresh(window);

        Assert.Equal(5000, window.ResultsGrid.Items.Count);
        Assert.True(window.ResultsPanel.ActualHeight < window.ActualHeight, $"The list is {window.ResultsPanel.ActualHeight} high.");
        Assert.NotNull(window.ResultsGrid.ItemContainerGenerator.ContainerFromIndex(0));
        Assert.Null(window.ResultsGrid.ItemContainerGenerator.ContainerFromIndex(4000));
        window.ExitForSmokeTest();
    });

    /// <summary>Going from the end of one long list to another shifted the second one to the left.</summary>
    [Fact]
    public void GoingFromOneLongListToAnotherKeepsTheColumnsInPlace() => ui.Run(() =>
    {
        using var window = Open(960, 620);
        var problems = new List<string>();
        foreach (var (command, count) in new Dictionary<string, int> { ["extensions"] = 26, ["net"] = 192, ["certs"] = 71 })
        {
            var tool = DashboardTools.ForCommand(command)!;
            window.SelectTool(tool);
            window.ReportCache.Store(
                [new ToolReport(tool.ReportName, "sample", [.. Enumerable.Range(0, count)
                    .Select(index => new ReportItem(Severity.Notable, $"item {index}", "detail", new Dictionary<string, string?>()))])],
                flaggedOnly: true);
            Refresh(window);
            foreach (var index in new HashSet<int> { 0, count / 2, count - 1 })
            {
                window.ResultsGrid.SelectedIndex = index;
                window.ResultsGrid.ScrollIntoView(window.ResultsGrid.SelectedItem);
                Audit(window, $"long-{tool.Command}-{index}", problems);
            }
        }
        window.ExitForSmokeTest();
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    });

    [Fact]
    public void ActionsOnAResultShowOnlyWhenTheyApply() => ui.Run(() =>
    {
        using var window = Open(1200, 820);
        window.SelectTool(Persistence);
        Assert.Equal(Visibility.Collapsed, window.FindingActionsPanel.Visibility);

        Fill(window, Persistence);
        Assert.Equal(Visibility.Collapsed, window.FindingActionsPanel.Visibility);
        Assert.Equal(LocalizationManager.Instance["SelectFinding"], window.SelectedFindingText.Text);

        window.ResultsGrid.SelectedIndex = 0;
        DashboardUi.Settle();
        Assert.Equal(Visibility.Visible, window.FindingActionsPanel.Visibility);
        Assert.Equal(window.BlockOutboundButton.IsEnabled, window.BlockOutboundButton.IsVisible);
        window.ExitForSmokeTest();
    });

    [Fact]
    public void InHighContrastThePagesKeepTheirLayoutAndUseTheColoursOfWindows() => ui.Run(() =>
    {
        var resources = System.Windows.Application.Current.Resources;
        var problems = new List<string>();
        HighContrastPalette.Forget();
        HighContrastPalette.Apply(resources, highContrast: true);
        try
        {
            using var window = Open(1200, 820);
            foreach (var command in new HashSet<string> { "all", "outbound-firewall", "usage" })
            {
                var tool = DashboardTools.ForCommand(command)!;
                window.SelectTool(tool);
                Fill(window, tool);
                window.ResultsGrid.SelectedIndex = 0;
                Audit(window, $"contrast-{command}", problems);
                var row = (DataGridRow)window.ResultsGrid.ItemContainerGenerator.ContainerFromIndex(0);
                Assert.Same(SystemColors.HighlightBrush, row.Background);
                Assert.Same(SystemColors.HighlightTextBrush, window.ResultsGrid.Columns[1].GetCellContent(row).GetValue(TextBlock.ForegroundProperty));
            }
            Assert.Same(SystemColors.WindowBrush, window.Background);
            Assert.Same(SystemColors.HighlightTextBrush, window.ScanButton.Foreground);
            window.ExitForSmokeTest();
        }
        finally
        {
            HighContrastPalette.Apply(resources, highContrast: false);
            HighContrastPalette.Forget();
        }
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    });

    [Fact]
    public void APeriodIsNamedInItsList() => ui.Run(() =>
    {
        using var window = Open(1200, 820);
        window.SelectTool(DashboardTools.ForCommand("usage")!);
        DashboardUi.Settle();

        var shown = LayoutAudit.Texts(window.UsagePeriodPicker).Select(text => text.Text);
        Assert.Equal([((KeyValuePair<int, string>)window.UsagePeriodPicker.SelectedItem).Value], shown);
        window.ExitForSmokeTest();
    });

    /// <summary>What a screen reader or the qualification harness relies on.</summary>
    [Fact]
    public void EveryButtonHasAnAccessibleName() => ui.Run(() =>
    {
        using var window = Open(660, 440);
        Assert.All(
            new ButtonBase[] { window.NavigationButton, window.ScanButton, window.SettingsButton, window.ExportButton, window.FlaggedOnly, window.RansomwareProtection },
            button => Assert.False(string.IsNullOrWhiteSpace(
                AutomationProperties.GetName(button) is { Length: > 0 } name ? name : button.Content as string)));
        window.ExitForSmokeTest();
    });

    /// <summary>A window off the screen: the tests may run while someone works.</summary>
    internal static MainWindow Open(double width, double height)
    {
        var window = new MainWindow
        {
            Width = width,
            Height = height,
            Left = -9000,
            Top = 0,
            WindowStartupLocation = WindowStartupLocation.Manual,
            ShowActivated = false,
        };
        window.Show();
        DashboardUi.Settle();
        return window;
    }

    internal static void Fill(MainWindow window, DashboardTool tool)
    {
        if (tool.Command == "all")
        {
            window.ReportCache.StoreOverview(SampleReports.For("all"), flaggedOnly: true);
        }
        else
        {
            window.ReportCache.Store(SampleReports.For(tool.Command), flaggedOnly: true);
        }
        Refresh(window);
    }

    /// <summary>Shows the page again, as the end of an analysis does.</summary>
    private static void Refresh(MainWindow window)
    {
        window.FlaggedOnly.IsChecked = false;
        window.FlaggedOnly.IsChecked = true;
        DashboardUi.Settle();
    }

    private static void Audit(Window window, string name, List<string> problems)
    {
        DashboardUi.Settle();
        problems.AddRange(LayoutAudit.Problems(window).Select(problem => $"{name}: {problem}"));
        LayoutAudit.Picture(window, name);
    }

    private static void Click(ButtonBase button)
    {
        button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
        DashboardUi.Settle();
    }

    private static void ReleaseMouseOn(DependencyObject list, Func<object, bool> wanted) =>
        LayoutAudit.Texts(list).First(text => wanted(text.DataContext)).RaiseEvent(
            new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left) { RoutedEvent = UIElement.PreviewMouseUpEvent });

    private static void Press(Window window, UIElement target, Key key)
    {
        var source = (HwndSource)PresentationSource.FromVisual(window)!;
        target.RaiseEvent(new KeyEventArgs(Keyboard.PrimaryDevice, source, 0, key) { RoutedEvent = Keyboard.PreviewKeyDownEvent });
        DashboardUi.Settle();
    }
}

using System.IO;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls.Primitives;

using WinSight.Application;
using WinSight.Core;

using Xunit;

namespace WinSight.Dashboard.Tests;

[Collection(DashboardUiCollection.Name)]
public sealed class SettingsWindowTests(DashboardUi ui) : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("winsight-settings-").FullName;

    private VirusTotalSettingsStore Store => new(Path.Combine(_root, "key.bin"));

    [Fact]
    public void ValidSave_PersistsKeyClosesDialogAndExposesHonestConfirmation() => ui.Run(() =>
    {
        var key = new string('a', 64);
        var window = new SettingsWindow(Store);
        window.Loaded += (_, _) =>
        {
            Assert.False(window.SaveSettingsButton.IsEnabled); // nothing typed: Enter saves nothing
            window.ApiKeyBox.Password = key;
            Assert.True(window.SaveSettingsButton.IsEnabled);
            Click(window.SaveSettingsButton);
        };

        Assert.True(window.ShowDialog());

        Assert.Equal(key, Store.LoadStoredKey());
        Assert.Equal(LocalizationManager.Instance["VtSaved"], window.SavedMessage);
        Assert.Contains("format", window.SavedMessage, StringComparison.OrdinalIgnoreCase);
    });

    /// <summary>Against a private key: the machine's own startup list is not touched.</summary>
    [Fact]
    public void TheStartupChoiceIsAppliedAtOnceAndReadBack() => ui.Run(() =>
    {
        var path = $@"Software\WinSight.Tests\{Guid.NewGuid():N}";
        using var root = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(path);
        try
        {
            var startup = new SignInStartup(@"C:\WinSight\winsight-dashboard.exe", root);
            var window = new SettingsWindow(Store, startup);
            Assert.False(window.StartWithWindows.IsChecked);
            Assert.Equal(LocalizationManager.Instance["StartupStateOff"], window.StartupStatus.Text);

            window.StartWithWindows.IsChecked = true;
            Click(window.StartWithWindows);
            Assert.Equal(SignInStartupState.On, startup.Read());
            Assert.Equal(LocalizationManager.Instance["StartupStateOn"], window.StartupStatus.Text);

            window.StartWithWindows.IsChecked = false;
            Click(window.StartWithWindows);
            Assert.Equal(SignInStartupState.Off, startup.Read());
            window.Close();
        }
        finally
        {
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
        }
    });

    /// <summary>
    /// Narrator and other assistive tools tick a box through its automation pattern, which raises no
    /// click: the box must not end up showing a choice that was never applied.
    /// </summary>
    [Fact]
    public void TheStartupChoiceMadeThroughAccessibilityIsApplied() => ui.Run(() =>
    {
        var path = $@"Software\WinSight.Tests\{Guid.NewGuid():N}";
        using var root = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(path);
        try
        {
            var startup = new SignInStartup(@"C:\WinSight\winsight-dashboard.exe", root);
            var window = new SettingsWindow(Store, startup);
            var toggle = (IToggleProvider)UIElementAutomationPeer.CreatePeerForElement(window.StartWithWindows);

            toggle.Toggle();
            Assert.Equal(SignInStartupState.On, startup.Read());
            Assert.True(window.StartWithWindows.IsChecked);
            Assert.Equal(LocalizationManager.Instance["StartupStateOn"], window.StartupStatus.Text);

            toggle.Toggle();
            Assert.Equal(SignInStartupState.Off, startup.Read());
            Assert.False(window.StartWithWindows.IsChecked);
            window.Close();
        }
        finally
        {
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
        }
    });

    public void Dispose()
    {
        VirusTotalConfiguration.SetStoredProcessKey(null);
        Directory.Delete(_root, recursive: true);
    }

    private static void Click(ButtonBase button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
}

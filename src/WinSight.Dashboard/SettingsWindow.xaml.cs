using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using WinSight.Application;
using WinSight.Core;

namespace WinSight.Dashboard;

/// <summary>What is set once: the language, starting with Windows, and the optional VirusTotal key.</summary>
public partial class SettingsWindow : Window
{
    private readonly VirusTotalSettingsStore _store;
    private readonly SignInStartup? _startup;

    /// <summary>Set while the box shows what was read back, which is not a choice to apply.</summary>
    private bool _showingStartup;

    public SettingsWindow()
        : this(VirusTotalSettingsStore.Default)
    {
    }

    internal SettingsWindow(VirusTotalSettingsStore store, SignInStartup? startup = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _startup = startup;
        InitializeComponent();
        LanguagePicker.ItemsSource = Text.SupportedLanguages;
        LanguagePicker.SelectedValue = Text.CurrentCode;
        RefreshStatus();
        RefreshStartup(changed: true);
    }

    /// <summary>Applied at once, here and in the main window.</summary>
    private void LanguagePicker_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (LanguagePicker.SelectedItem is UiLanguage language && language.Code != Text.CurrentCode)
        {
            Text.SetCulture(language.Code, remember: true);
            RefreshStatus();
            RefreshStartup(changed: true);
        }
    }

    /// <summary>
    /// Applied at once, unlike the key below: there is nothing to type or validate. Checked and
    /// Unchecked rather than Click: assistive tools tick the box without clicking it.
    /// </summary>
    private void StartWithWindows_Changed(object sender, RoutedEventArgs e)
    {
        if (_startup is not null && !_showingStartup)
        {
            RefreshStartup(StartWithWindows.IsChecked == true ? _startup.TryEnable() : _startup.TryDisable());
        }
    }

    /// <summary>Shows what Windows will really do, read back rather than assumed from the click.</summary>
    private void RefreshStartup(bool changed)
    {
        var state = _startup?.Read() ?? SignInStartupState.Unknown;
        StartWithWindows.IsEnabled = _startup is not null;
        _showingStartup = true;
        try
        {
            StartWithWindows.IsChecked = state is SignInStartupState.On or SignInStartupState.DisabledByWindows;
        }
        finally
        {
            _showingStartup = false;
        }
        StartupStatus.Text = changed ? Text[$"StartupState{state}"] : Text["StartupChangeFailed"];
    }

    private static LocalizationManager Text => LocalizationManager.Instance;

    public string? SavedMessage { get; private set; }

    private void RefreshStatus()
    {
        StatusText.Text = _store.EnvironmentOverrideActive
            ? Text["VtStatusEnvironment"]
            : _store.HasStoredKey
                ? Text["VtStatusEnabled"]
                : Text["VtStatusDisabled"];
    }

    private void ApiKeyBox_PasswordChanged(object sender, RoutedEventArgs e) =>
        SaveSettingsButton.IsEnabled = ApiKeyBox.SecurePassword.Length > 0;

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        var key = ApiKeyBox.Password.Trim();
        if (!VirusTotalSettingsStore.IsPlausibleApiKey(key))
        {
            ShowError(Text["VtInvalidKey"]);
            return;
        }

        if (!TrySettingsAction(() =>
        {
            _store.Save(key);
            _store.ApplySavedKeyToCurrentProcess(key);
            ApiKeyBox.Clear();
        }))
        {
            return;
        }

        SavedMessage = _store.EnvironmentOverrideActive
            ? Text["VtSavedEnvironment"]
            : Text["VtSaved"];
        DialogResult = true;
    }

    private void DisableButton_Click(object sender, RoutedEventArgs e)
    {
        TrySettingsAction(() =>
        {
            _store.Clear();
            _store.DisableForCurrentProcess();
            ApiKeyBox.Clear();
            StatusText.Text = _store.EnvironmentOverrideActive
                ? Text["VtDisabledEnvironment"]
                : Text["VtDisabled"];
        });
    }

    private void GetKeyButton_Click(object sender, RoutedEventArgs e)
    {
        TrySettingsAction(() =>
        {
            var explorer = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "explorer.exe");
            var startInfo = new ProcessStartInfo(explorer) { UseShellExecute = false };
            startInfo.ArgumentList.Add("https://www.virustotal.com/gui/my-apikey");
            VirusTotalConfiguration.RemoveFromChildEnvironment(startInfo);
            _ = Process.Start(startInfo);
        });
    }

    private bool TrySettingsAction(Action action)
    {
        try
        {
            action();
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException
                                     or UnauthorizedAccessException or SecurityException
                                     or CryptographicException or Win32Exception or ExternalException)
        {
            ShowError(Text.Format("VtSettingsError", ex.Message));
            return false;
        }
    }

    private void ShowError(string message) => System.Windows.MessageBox.Show(
        this,
        message,
        Text["SettingsTitle"],
        MessageBoxButton.OK,
        MessageBoxImage.Warning);
}

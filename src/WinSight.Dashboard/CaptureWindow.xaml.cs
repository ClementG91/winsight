using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;

using WinSight.Application;
using WinSight.AvMonitor;
using WinSight.Reporting;
using WinSight.Response;

namespace WinSight.Dashboard;

/// <summary>
/// The decision surface for a camera or microphone use: later, always allow, or close the application.
/// </summary>
/// <remarks>Thin on purpose: <see cref="CaptureDecision"/> decides and acts.</remarks>
public partial class CaptureWindow : Window
{
    private readonly DeviceUsage _usage;
    private readonly string _app;
    private readonly CaptureDecision _decision;
    private readonly Func<string, bool> _confirm;

    internal CaptureWindow(
        DeviceUsage usage, CaptureDeviceAlert alert, CaptureDecision decision, Func<string, bool>? confirm = null)
    {
        ArgumentNullException.ThrowIfNull(alert);
        _usage = usage ?? throw new ArgumentNullException(nameof(usage));
        _decision = decision ?? throw new ArgumentNullException(nameof(decision));
        _confirm = confirm ?? AskYesNo;
        _app = UntrustedDisplayText.Neutralize(alert.AppLabel);
        InitializeComponent();

        HeadingText.Text = Text[usage.Kind == DeviceKind.Webcam ? "CaptureHeadingWebcam" : "CaptureHeadingMicrophone"];
        AppText.Text = _app;
        PathText.Text = UntrustedDisplayText.Neutralize(usage.App);
        ProcessText.Text = UntrustedDisplayText.Neutralize(
            alert.ProcessLabel is { } label ? Text.Format("AlertProcess", label) : Text["AlertNoProcess"]);
        BrowserText.Visibility = CaptureDecision.IsBrowser(usage) ? Visibility.Visible : Visibility.Collapsed;
        AllowButton.IsEnabled = EndButton.IsEnabled = CaptureDecision.CanAllow(usage);
    }

    private static LocalizationManager Text => LocalizationManager.Instance;

    internal static string CloseMessageKeyFor(ResponseOutcome outcome) => outcome switch
    {
        ResponseOutcome.Succeeded => "CaptureClosed",
        ResponseOutcome.TargetNotFound => "CaptureNotRunning",
        ResponseOutcome.PartiallyApplied => "CapturePartlyClosed",
        ResponseOutcome.TargetProtected => "RansomwareTargetProtected",
        _ => "RansomwareActionRefused",
    };

    private void LaterButton_Click(object sender, RoutedEventArgs e) => Close();

    private void AllowButton_Click(object sender, RoutedEventArgs e) => Try(() =>
    {
        var rule = _decision.Allow(_usage, out var result);
        AllowButton.IsEnabled = rule is null;
        ShowStatus(ResponseDiagnosticsPresenter.ForAllow(result, rule?.Id));
    });

    private void EndButton_Click(object sender, RoutedEventArgs e) => Try(() =>
    {
        var processes = _decision.Running(_usage);
        if (processes.Count == 0)
        {
            ShowStatus(Text["CaptureNotRunning"]);
            return;
        }
        var list = CaptureDeviceAlertComposer.ProcessList(processes, 10);
        if (_confirm(Text.Format("CaptureCloseConfirm", _app, UntrustedDisplayText.Neutralize(list))))
        {
            var outcome = _decision.Close(processes);
            EndButton.IsEnabled = outcome != ResponseOutcome.Succeeded;
            ShowStatus(Text.Format(CloseMessageKeyFor(outcome), _app));
        }
    });

    private void PrivacyButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            using var settings = Process.Start(DashboardWindowsActions.StartInfo(
                _usage.Kind == DeviceKind.Webcam ? DashboardWindowsAction.Privacy : DashboardWindowsAction.MicrophonePrivacy));
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or FileNotFoundException)
        {
            ShowStatus(Text["CaptureSettingsFailed"]);
        }
    }

    private void Try(Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception
                                     or System.Security.SecurityException or InvalidOperationException)
        {
            ShowStatus(Text["AlertFailed"]);
        }
    }

    private void ShowStatus(string message)
    {
        StatusText.Text = message;
        StatusPanel.Visibility = Visibility.Visible;
    }

    private bool AskYesNo(string question) => System.Windows.MessageBox.Show(
        this, question, Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
}

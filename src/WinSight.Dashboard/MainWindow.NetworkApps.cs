using System.Windows;

using WinSight.Application;
using Forms = System.Windows.Forms;

namespace WinSight.Dashboard;

/// <summary>
/// Says when an application uses the network for the first time. Off until the operator asks for it.
/// </summary>
public partial class MainWindow
{
    private readonly PackageNameResolver _packageNames = new(new InstalledPackageNameSource());
    private NetworkAppWatch? _networkApps;

    /// <summary>Setting IsChecked raises Checked, which is what starts the watch.</summary>
    private void RestoreNetworkAppAlerts()
    {
        if (_protectionSettings.NetworkAppAlertsEnabled)
        {
            NetworkAppAlertsToggle.IsChecked = true;
        }
    }

    private void NetworkAppAlertsToggle_Checked(object sender, RoutedEventArgs e)
    {
        if (_initializing || _disposed || _networkApps is not null)
        {
            return;
        }
        _protectionSettings.SetNetworkAppAlertsEnabled(true);
        _networkApps = NetworkAppWatch.CreateDefault(OnNetworkAppNews);
        _networkApps.Start();
        RefreshProtectionHealth();
    }

    private void NetworkAppAlertsToggle_Unchecked(object sender, RoutedEventArgs e)
    {
        // Not in StopNetworkAppAlerts: closing the dashboard is not turning this off.
        _protectionSettings.SetNetworkAppAlertsEnabled(false);
        StopNetworkAppAlerts();
        RefreshProtectionHealth();
    }

    private void StopNetworkAppAlerts()
    {
        _networkApps?.Dispose();
        _networkApps = null;
    }

    /// <summary>On the watching thread: journal first, then one balloon whatever the number.</summary>
    private void OnNetworkAppNews(NetworkAppNews news)
    {
        var alerts = NetworkAppAlerts.Compose(news, DateTimeOffset.Now);
        foreach (var alert in alerts)
        {
            _ = AlertJournal.TryAppend(alert); // a failed write is counted and shown in protection health
        }
        var balloon = NetworkAppBalloon.Compose(news, Text, _packageNames.NameOfFamily);
        // Asynchronous: the watch must not wait for the UI thread, which waits for it when closing.
        Dispatcher.BeginInvoke(() =>
        {
            if (_disposed || _networkApps is null)
            {
                return;
            }
            _balloonAlert = alerts[0];
            _trayIcon.ShowBalloonTip(
                5000,
                balloon.Title,
                balloon.Body,
                balloon.Warn ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
        });
    }
}

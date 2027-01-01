using System.Diagnostics;
using System.IO;
using WinSight.Core;

namespace WinSight.Dashboard;

/// <summary>Allowlisted launch descriptions for trusted Windows management surfaces.</summary>
public static class DashboardWindowsActions
{
    public static string LabelResource(DashboardWindowsAction action) => action switch
    {
        DashboardWindowsAction.StartupApps => "OpenStartupSettings",
        DashboardWindowsAction.Privacy or DashboardWindowsAction.MicrophonePrivacy => "OpenPrivacySettings",
        DashboardWindowsAction.Network => "OpenResourceMonitor",
        DashboardWindowsAction.NetworkSettings => "OpenNetworkSettings",
        DashboardWindowsAction.Firewall => "OpenFirewall",
        DashboardWindowsAction.Processes => "OpenTaskManager",
        DashboardWindowsAction.InstalledApps => "OpenInstalledApps",
        DashboardWindowsAction.Certificates => "OpenCertificates",
        DashboardWindowsAction.RemoteDesktop => "OpenRemoteDesktopSettings",
        _ => "OpenWindowsTool",
    };

    public static ProcessStartInfo StartInfo(DashboardWindowsAction action)
    {
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        if (action is DashboardWindowsAction.Processes or DashboardWindowsAction.Network)
        {
            var executable = action == DashboardWindowsAction.Processes ? "Taskmgr.exe" : "resmon.exe";
            return Sanitized(Path.Combine(system, executable));
        }

        if (action is DashboardWindowsAction.Firewall or DashboardWindowsAction.Certificates)
        {
            var startInfo = Sanitized(Path.Combine(system, "mmc.exe"));
            startInfo.ArgumentList.Add(Path.Combine(
                system,
                action == DashboardWindowsAction.Firewall ? "wf.msc" : "certlm.msc"));
            return startInfo;
        }

        var settingsUri = action switch
        {
            DashboardWindowsAction.StartupApps => "ms-settings:startupapps",
            DashboardWindowsAction.Privacy => "ms-settings:privacy-webcam",
            DashboardWindowsAction.MicrophonePrivacy => "ms-settings:privacy-microphone",
            DashboardWindowsAction.NetworkSettings => "ms-settings:network-status",
            DashboardWindowsAction.InstalledApps => "ms-settings:appsfeatures",
            DashboardWindowsAction.RemoteDesktop => "ms-settings:remotedesktop",
            _ => throw new InvalidOperationException("No Windows action is configured."),
        };
        var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        var settings = Sanitized(explorer);
        settings.ArgumentList.Add(settingsUri);
        return settings;
    }

    private static ProcessStartInfo Sanitized(string executable)
    {
        var startInfo = new ProcessStartInfo(executable) { UseShellExecute = false };
        VirusTotalConfiguration.RemoveFromChildEnvironment(startInfo);
        return startInfo;
    }
}

namespace WinSight.Dashboard;

public enum DashboardWindowsAction
{
    None,
    StartupApps,
    Privacy,
    MicrophonePrivacy,
    Network,
    NetworkSettings,
    Firewall,
    Processes,
    InstalledApps,
    Certificates,
    RemoteDesktop,
}

/// <summary>The groups of the navigation, in the order they are shown.</summary>
public enum ToolCategory
{
    Essentials,
    Programs,
    Privacy,
    Network,
    Windows,
}

public sealed record DashboardTool(
    string Label,
    string Command,
    string ReportName,
    string ShortDescription,
    string Description,
    string Guidance,
    ToolCategory Category,
    DashboardWindowsAction WindowsAction = DashboardWindowsAction.None);

/// <summary>Localized catalog shared by navigation, progress and report routing.</summary>
public static class DashboardTools
{
    private static IReadOnlyList<DashboardTool> _all = Build();

    public static IReadOnlyList<DashboardTool> All => _all;

    public static void Reload() => _all = Build();

    private static IReadOnlyList<DashboardTool> Build() =>
    [
        Tool(ToolCategory.Essentials, "Overview", "all", "all"),
        Tool(ToolCategory.Essentials, "Alerts", "alerts", "alerts"),
        Tool(ToolCategory.Essentials, "Changes", "changes", "changes"),
        Tool(ToolCategory.Programs, "Persistence", "persistence", "persistence", DashboardWindowsAction.StartupApps),
        Tool(ToolCategory.Programs, "Processes", "processes", "processes", DashboardWindowsAction.Processes),
        Tool(ToolCategory.Programs, "Modules", "modules", "modules", DashboardWindowsAction.Processes),
        Tool(ToolCategory.Programs, "Extensions", "extensions", "extensions", DashboardWindowsAction.InstalledApps),
        Tool(ToolCategory.Privacy, "Av", "av", "camera-mic", DashboardWindowsAction.Privacy),
        Tool(ToolCategory.Privacy, "AvHistory", "av-history", "camera-mic-history", DashboardWindowsAction.Privacy),
        Tool(ToolCategory.Privacy, "Input", "input", "input"),
        Tool(ToolCategory.Privacy, "Presence", "presence", "presence"),
        Tool(ToolCategory.Network, "OutboundFirewall", "outbound-firewall", "outbound-firewall", DashboardWindowsAction.Firewall),
        Tool(ToolCategory.Network, "Firewall", "firewall", "firewall", DashboardWindowsAction.Firewall),
        Tool(ToolCategory.Network, "Network", "net", "connections", DashboardWindowsAction.Network),
        Tool(ToolCategory.Network, "Usage", "usage", "network-usage", DashboardWindowsAction.NetworkSettings),
        Tool(ToolCategory.Network, "Dns", "dns", "dns", DashboardWindowsAction.NetworkSettings),
        Tool(ToolCategory.Network, "NetConfig", "netconfig", "netconfig", DashboardWindowsAction.NetworkSettings),
        Tool(ToolCategory.Network, "Hosts", "hosts", "hosts"),
        Tool(ToolCategory.Network, "Remote", "remote", "remote", DashboardWindowsAction.RemoteDesktop),
        Tool(ToolCategory.Windows, "Integrity", "integrity", "integrity"),
        Tool(ToolCategory.Windows, "Drivers", "drivers", "drivers"),
        Tool(ToolCategory.Windows, "Certificates", "certs", "certificates", DashboardWindowsAction.Certificates),
        Tool(ToolCategory.Windows, "Hijack", "hijack", "hijack"),
    ];

    private static DashboardTool Tool(
        ToolCategory category,
        string resourceName,
        string command,
        string reportName,
        DashboardWindowsAction windowsAction = DashboardWindowsAction.None)
    {
        var text = LocalizationManager.Instance;
        var prefix = $"Tool{resourceName}";
        return new DashboardTool(
            text[$"{prefix}Label"],
            command,
            reportName,
            text[$"{prefix}Short"],
            text[$"{prefix}Description"],
            text[$"{prefix}Guidance"],
            category,
            windowsAction);
    }

    public static DashboardTool? ForCommand(string command) =>
        All.FirstOrDefault(tool => tool.Command.Equals(command, StringComparison.OrdinalIgnoreCase));

    public static DashboardTool? ForReport(string reportName) =>
        All.FirstOrDefault(tool => tool.ReportName.Equals(reportName, StringComparison.OrdinalIgnoreCase));
}

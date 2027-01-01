using WinSight.Application;

namespace WinSight.Dashboard;

/// <summary>Puts the state of the real-time protections into the user's words.</summary>
internal static class ProtectionHealthPresenter
{
    private static readonly LocalizationManager Text = LocalizationManager.Instance;

    /// <summary>The weakest state, as the badge says it.</summary>
    public static string Heading(ProtectionState overall) => Text[$"ProtectionHealth{overall}"];

    /// <summary>The brush of the badge's dot. The words next to it carry the same meaning.</summary>
    public static string DotBrushKey(ProtectionState overall) => overall switch
    {
        ProtectionState.Active => "HeaderOnBrush",
        ProtectionState.Partial => "HeaderWarningBrush",
        ProtectionState.Failed => "HeaderDangerBrush",
        _ => "HeaderSubtleTextBrush",
    };

    /// <summary>One monitor: its name, its state, and how much of what it was asked to watch it watches.</summary>
    public static string Line(MonitorHealth monitor) =>
        Text.Format(LineKey(monitor), Name(monitor.Name), monitor.Armed, monitor.Requested);

    private static string LineKey(MonitorHealth monitor) => monitor.State switch
    {
        ProtectionState.Off => "MonitorLineOff",
        ProtectionState.Failed => "MonitorLineFailed",
        ProtectionState.Partial when monitor.LostObservations => "MonitorLinePartialLost",
        ProtectionState.Partial => "MonitorLinePartial",
        _ => "MonitorLineActive",
    };

    private static string Name(string monitor) => monitor switch
    {
        "Guardian" => Text["MonitorGuardian"],
        "Camera/Mic" => Text["MonitorCameraMic"],
        "Ransomware" => Text["MonitorRansomware"],
        "Network apps" => Text["MonitorNetworkApps"],
        "Attribution" => Text["MonitorAttribution"],
        _ => monitor,
    };
}

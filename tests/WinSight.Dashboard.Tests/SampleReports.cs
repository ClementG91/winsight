using System.Globalization;

using WinSight.Reporting;

namespace WinSight.Dashboard.Tests;

/// <summary>Invented results, one set per tool, with names as long as real ones.</summary>
internal static class SampleReports
{
    private const string App = @"C:\Program Files\Contoso Collaboration\Application\149.0.2815.3\contoso-updater-service.exe";

    private static readonly string[] OverviewSample = ["persistence", "net", "extensions", "integrity"];

    public static IReadOnlyList<ToolReport> For(string command)
    {
        var tool = DashboardTools.ForCommand(command)!;
        if (command == "all")
        {
            return [.. OverviewSample.SelectMany(For)];
        }
        var report = new ToolReport(tool.ReportName, "sample", [.. Enumerable.Range(1, 6).Select(index => Item(tool.ReportName, index))]);
        return command == "usage" ? [report, new ToolReport("network-usage-timeline", "sample", [])] : [report];
    }

    private static ReportItem Item(string tool, int index)
    {
        var when = new DateTimeOffset(2026, 12, 3, 9, index, 0, TimeSpan.Zero).ToString("O", CultureInfo.InvariantCulture);
        (string, string?)[] fields = tool switch
        {
            "persistence" => [("vector", "RunKey"), ("name", "Contoso Updater"), ("location", "HKCU Run"), ("image", App), ("status", "Unsigned")],
            "processes" => [("name", "contoso-updater-service"), ("pid", $"{index}204"), ("path", App), ("signature", "Unsigned")],
            "modules" => [("process", "contoso"), ("pid", "1204"), ("module", "helper.dll"), ("path", App), ("signature", "Unsigned")],
            "connections" => [("process", "contoso-updater-service"), ("pid", "1204"), ("image", App), ("state", "Established"),
                ("local", "192.168.1.20:51000"), ("remote", "203.0.113.7:443"), ("signature", "SignedTrusted")],
            "alerts" => [("source", "Guardian"), ("kind", "RunKey"), ("time", when), ("detail", App)],
            "extensions" => [("name", "Contoso Helper"), ("highRisk", "True"), ("fromStore", "False"), ("hostPermissions", "<all_urls>")],
            "hosts" => [("hostname", "example.test"), ("address", "0.0.0.0"), ("isSink", "True")],
            "outbound-firewall" => index == 1
                ? [("kind", "status"), ("available", "True"), ("mode", "Enforce"), ("enforcement", "True"), ("effectiveState", "Enforcing"), ("ask", "Off")]
                : [("kind", "policy"), ("path", App), ("action", "Block"), ("enabled", "True")],
            _ => [("name", "Contoso Helper"), ("path", App), ("signature", "Unsigned")],
        };
        return new ReportItem(
            index switch { 1 => Severity.Notable, 2 => Severity.Unverified, _ => Severity.Info },
            "Contoso Helper", App, fields.ToDictionary(field => field.Item1, field => field.Item2));
    }
}

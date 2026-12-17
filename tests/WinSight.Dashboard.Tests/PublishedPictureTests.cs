using WinSight.Reporting;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>
/// The pictures of the README and the website, drawn from invented results: nothing of the computer that draws
/// them can show. They are written only when the variable of <see cref="LayoutAudit"/> names a folder.
/// </summary>
[Collection(DashboardUiCollection.Name)]
public sealed class PublishedPictureTests(DashboardUi ui)
{
    private const double Scale = 1.5;

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void ThePublishedPagesShowTheirExampleInFull(string language) => ui.Run(() =>
    {
        LocalizationManager.Instance.SetCulture(language);
        using var window = DashboardWindowTests.Open(1200, 820);
        foreach (var report in new[] { Startup, Firewall })
        {
            var tool = DashboardTools.All.Single(tool => tool.ReportName == report.Tool);
            window.SelectTool(tool);
            window.ReportCache.Store(report, flaggedOnly: false);
            window.FlaggedOnly.IsChecked = true;
            window.FlaggedOnly.IsChecked = false;
            window.ResultsGrid.SelectedIndex = 1;
            DashboardUi.Settle();

            Assert.Equal(report.Items.Count, window.ResultsGrid.Items.Count);
            Assert.Empty(LayoutAudit.Problems(window));
            LayoutAudit.Picture(window, $"published-{report.Tool}-{language}", Scale);
        }
        window.ExitForSmokeTest();
    });

    private static ToolReport Startup => new("persistence", "example",
    [
        Autostart(Severity.Notable, "RunKey", "Contoso Updater", @"C:\Users\user\AppData\Local\Temp\updater.exe", "Unsigned"),
        Autostart(Severity.Notable, "ScheduledTask", "Fabrikam Sync", @"C:\ProgramData\Fabrikam\sync.exe", "FileMissing"),
        Autostart(Severity.Info, "RunKey", "SecurityHealth", @"C:\Windows\System32\SecurityHealthSystray.exe", "SignatureValid"),
        Autostart(Severity.Info, "Service", "Spooler", @"C:\Windows\System32\spoolsv.exe", "SignatureValid"),
        Autostart(Severity.Info, "Service", "WinDefend", @"C:\Program Files\Windows Defender\MsMpEng.exe", "SignatureValid"),
        Autostart(Severity.Info, "Winlogon", "Shell", @"C:\Windows\explorer.exe", "SignatureValid"),
        Autostart(Severity.Info, "StartupFolder", "Contoso Notes", @"C:\Program Files\Contoso\notes.exe", "SignatureValid"),
        Autostart(Severity.Info, "PrintMonitor", "Local Port", @"C:\Windows\System32\localspl.dll", "SignatureValid"),
    ]);

    private static ToolReport Firewall => new(WinSight.Application.FirewallServiceAdapter.ReportTool, "example",
    [
        Row(Severity.Info, "Outbound firewall", ("kind", "status"), ("available", "True"), ("mode", "Audit"),
            ("enforcement", "False"), ("effectiveState", "AuditOnly"), ("ask", "Off")),
        Rule(@"C:\Program Files\Contoso\notes.exe", "Block"),
        Rule(@"C:\ProgramData\Fabrikam\sync.exe", "Block"),
        Rule(@"C:\Program Files\Contoso\backup.exe", "Allow"),
    ]);

    private static ReportItem Autostart(Severity severity, string vector, string name, string image, string status) =>
        Row(severity, name, ("vector", vector), ("name", name), ("image", image), ("status", status));

    private static ReportItem Rule(string path, string action) =>
        Row(Severity.Info, path, ("kind", "policy"), ("path", path), ("action", action), ("enabled", "True"));

    private static ReportItem Row(Severity severity, string title, params (string Key, string? Value)[] fields) =>
        new(severity, title, title, fields.ToDictionary(field => field.Key, field => field.Value));
}

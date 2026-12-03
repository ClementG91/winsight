using System.IO;
using System.Text;

using WinSight.Application;
using WinSight.Reporting;

namespace WinSight.Dashboard;

/// <summary>What the Export button writes, in the format the chosen file name asks for.</summary>
internal static class DashboardExport
{
    public static byte[] Render(
        string fileName, IReadOnlyList<ToolReport> reports, DateTimeOffset takenAt, LocalizationManager text)
    {
        switch (Path.GetExtension(fileName).ToLowerInvariant())
        {
            case ".html" or ".htm":
                return ReportExport.Html(reports, takenAt, Labels(text));
            case ".csv":
                // What a spreadsheet set to this region expects between two cells.
                return ReportExport.Csv(reports, text.Culture.TextInfo.ListSeparator);
            default:
                using (var json = new StringWriter())
                {
                    ReportRenderer.RenderJson(reports, json);
                    return Encoding.UTF8.GetBytes(json.ToString());
                }
        }
    }

    private static HtmlReportText Labels(LocalizationManager text) => new()
    {
        Language = text.Culture.TwoLetterISOLanguageName,
        Title = text["HtmlTitle"],
        Notice = text["HtmlNotice"],
        Notable = text["NotableSeverity"],
        Unverified = text["UnverifiedSeverity"],
        Info = text["InfoSeverity"],
        Fields = text["HtmlFields"],
        NoItems = text["NoItems"],
        Moment = moment => moment.ToLocalTime().ToString("f", text.Culture),
        Tool = tool => DashboardTools.ForReport(tool)?.Label ?? tool,
        Summary = report => DashboardResultSummary.Format(text, report.Items.Count, report.NotableCount),
        Item = (tool, item) =>
        {
            var presented = DashboardFindingPresenter.Present(tool, item, text);
            return (presented.Title, presented.Detail);
        },
    };
}

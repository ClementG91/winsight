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

    /// <summary>Puts the report at the path chosen in the save window, over the file that was confirmed there.</summary>
    /// <remarks>
    /// The window asks before it replaces a file, so unlike <see cref="ReportExport.TryWrite"/> this does
    /// replace one, on any folder the user can write to, a share included. The report is written beside it
    /// first: if the disk fills up or the share goes away, the previous report is still whole. The name
    /// itself is replaced, so a link there is replaced too and the file it led to is not touched.
    /// </remarks>
    public static void Write(string path, byte[] content)
    {
        var beside = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var file = new FileStream(beside, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(content);
                file.Flush(flushToDisk: true);
            }
            File.Move(beside, path, overwrite: true);
        }
        catch
        {
            TryDelete(beside);
            throw;
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The failure that brought us here is the one to report.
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

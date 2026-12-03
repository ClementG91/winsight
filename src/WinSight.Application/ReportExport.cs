using System.Text;

using WinSight.Core;
using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>Writes a report as a file of its own, for <c>--html</c> and <c>--csv</c>.</summary>
/// <remarks>
/// WinSight writes the file itself rather than leaving it to <c>&gt;</c>, which changes the encoding
/// under Windows PowerShell 5.1.
/// </remarks>
public static class ReportExport
{
    /// <summary>The text of a CSV file, with the mark that tells a spreadsheet it is UTF-8.</summary>
    public static byte[] Csv(IReadOnlyList<ToolReport> reports, string separator = ",") =>
        [.. Encoding.UTF8.Preamble, .. Encoding.UTF8.GetBytes(CsvReport.Render(reports, separator))];

    /// <summary>The text of an HTML file.</summary>
    public static byte[] Html(
        IReadOnlyList<ToolReport> reports, DateTimeOffset takenAt, HtmlReportText? text = null) =>
        Encoding.UTF8.GetBytes(HtmlReport.Render(reports, takenAt, text));

    /// <summary>
    /// The full path of a file that does not exist yet, or null. Asked before the scan, which can take a
    /// minute that would be lost.
    /// </summary>
    public static string? NewLocalFile(string path)
    {
        try
        {
            var full = Path.GetFullPath(path);
            using var existing = AutomaticFileAccess.TryAcquire(full, out var missing);
            return missing && AutomaticFileAccess.DirectoryExists(Path.GetDirectoryName(full)) ? full : null;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException)
        {
            return null;
        }
    }

    /// <summary>Writes a new local file. It never replaces one and never follows a link.</summary>
    public static bool TryWrite(string fullPath, byte[] content) =>
        AutomaticFileAccess.TryCreateNewFile(fullPath, content);
}

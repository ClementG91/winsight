using System.Globalization;
using System.Text;

namespace WinSight.Reporting;

/// <summary>
/// Renders reports as one CSV table, a row per item.
/// </summary>
/// <remarks>
/// A spreadsheet runs what it takes for a formula, and the values come from whoever wrote the registry
/// or named the file. Every cell is quoted, and one that would start a formula gets an apostrophe
/// first, which a spreadsheet shows as text. Values are escaped and bounded as they are on screen; the
/// JSON report is the one that keeps them exactly.
/// </remarks>
public static class CsvReport
{
    private const string FormulaStarts = "=+-@＝＋－＠";

    private static readonly string[] Columns = ["tool", "severity", "title", "detail"];

    /// <param name="reports">What to write.</param>
    /// <param name="separator">
    /// What the reader's spreadsheet expects between two cells: a semicolon where the comma is the
    /// decimal mark.
    /// </param>
    public static string Render(IReadOnlyList<ToolReport> reports, string separator = ",")
    {
        ArgumentNullException.ThrowIfNull(reports);
        ArgumentException.ThrowIfNullOrEmpty(separator);

        var fields = reports
            .SelectMany(report => report.Items)
            .SelectMany(item => item.Fields.Keys)
            .Distinct()
            .Order(StringComparer.Ordinal)
            .ToList();
        var csv = new StringBuilder();
        AppendRow(csv, separator, Columns.Concat(fields.Select(ColumnName)));
        foreach (var report in reports)
        {
            foreach (var item in report.Items)
            {
                AppendRow(csv, separator, new[]
                {
                    report.Tool,
                    item.Severity.ToString().ToLower(CultureInfo.InvariantCulture),
                    item.Title,
                    item.Detail,
                }.Concat(fields.Select(field => item.Fields.GetValueOrDefault(field))));
            }
        }
        return csv.ToString();
    }

    /// <summary>PowerShell refuses to import a table that has the same column twice.</summary>
    private static string ColumnName(string field) =>
        Columns.Contains(field, StringComparer.OrdinalIgnoreCase) ? $"field:{field}" : field;

    private static void AppendRow(StringBuilder csv, string separator, IEnumerable<string?> cells) =>
        csv.AppendJoin(separator, cells.Select(Cell)).Append("\r\n");

    private static string Cell(string? value)
    {
        // A leading tab or line break is already written as "\t" or "\n", which starts no formula.
        var text = UntrustedDisplayText.Neutralize(value);
        var opensFormula = text.TrimStart() is [var first, ..] && FormulaStarts.Contains(first);
        return $"\"{(opensFormula ? "'" : string.Empty)}{text.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
    }
}

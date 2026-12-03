using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;

namespace WinSight.Reporting;

/// <summary>What WinSight itself writes in an HTML report. English unless the dashboard translates it.</summary>
public sealed record HtmlReportText
{
    /// <summary>The <c>lang</c> of the document.</summary>
    public string Language { get; init; } = "en";

    public string Title { get; init; } = "WinSight report";

    /// <summary>How to read it, above the first report.</summary>
    public string Notice { get; init; } =
        "Read-only observations of one computer at one moment. Something flagged is worth checking; it is "
        + "not proof of malware. This file can name users, programs and folders: read it before sharing it.";

    public string Notable { get; init; } = "Notable";

    public string Unverified { get; init; } = "Unverified";

    public string Info { get; init; } = "Info";

    /// <summary>On the part of a row that opens.</summary>
    public string Fields { get; init; } = "All fields";

    public string NoItems { get; init; } = "No item.";

    /// <summary>How the moment the reports were taken reads.</summary>
    public Func<DateTimeOffset, string> Moment { get; init; } =
        moment => moment.UtcDateTime.ToString("u", CultureInfo.InvariantCulture);

    /// <summary>The name of a check, from the name of its report.</summary>
    public Func<string, string> Tool { get; init; } = tool => tool;

    /// <summary>The line under the name of a check.</summary>
    public Func<ToolReport, string> Summary { get; init; } = report => report.Summary;

    /// <summary>What an item says, from the report it is in.</summary>
    public Func<string, ReportItem, (string Title, string Detail)> Item { get; init; } =
        (_, item) => (item.Title, item.Detail);
}

/// <summary>
/// Renders reports as one HTML file that needs nothing else: no script, no image, no font, no request.
/// </summary>
/// <remarks>
/// The values come from the machine, so from whoever wrote a registry value or named a file. Each is
/// neutralised as it is on screen and then encoded. The content policy refuses everything but the one
/// style sheet below, by its hash, so that a mistake here still runs nothing in the browser.
/// </remarks>
public static class HtmlReport
{
    private const string Style = """
        :root{color-scheme:light dark;--text:#0f172a;--soft:#475569;--page:#f8fafc;--card:#fff;--edge:#cbd5e1;--notable:#b91c1c;--unverified:#92400e}
        @media (prefers-color-scheme:dark){:root{--text:#e2e8f0;--soft:#94a3b8;--page:#0f172a;--card:#1e293b;--edge:#334155;--notable:#fca5a5;--unverified:#fcd34d}}
        body{margin:0 auto;max-width:72rem;padding:1.5rem;font:15px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--text);background:var(--page)}
        h1{font-size:1.6rem;margin:0}h2{font-size:1.2rem;margin:0}
        p{margin:.25rem 0}.soft{color:var(--soft)}
        section{margin-top:1.5rem;padding:1rem;background:var(--card);border:1px solid var(--edge);border-radius:8px}
        ul{list-style:none;margin:.75rem 0 0;padding:0}
        li{padding:.6rem 0;border-top:1px solid var(--edge);overflow-wrap:anywhere}
        .mark{font-size:.8rem;font-weight:600;border:1px solid;border-radius:4px;padding:0 .4rem;margin-right:.5rem;color:var(--soft)}
        .notable .mark{color:var(--notable)}.unverified .mark{color:var(--unverified)}
        summary{cursor:pointer;color:var(--soft);font-size:.9rem}
        dl{display:grid;grid-template-columns:minmax(8rem,max-content) 1fr;gap:.1rem 1rem;margin:.5rem 0 0;font-size:.9rem}
        dt{color:var(--soft)}dd{margin:0}
        @media print{body{max-width:none;padding:0}section{border:0;padding:0}li{break-inside:avoid}}
        """;

    /// <param name="reports">What to write.</param>
    /// <param name="generatedAt">When the reports were taken.</param>
    /// <param name="text">What WinSight writes around them.</param>
    public static string Render(
        IReadOnlyList<ToolReport> reports,
        DateTimeOffset generatedAt,
        HtmlReportText? text = null)
    {
        ArgumentNullException.ThrowIfNull(reports);
        text ??= new HtmlReportText();

        // Line breaks are part of what the browser hashes, and the source file may have either kind.
        var style = Style.ReplaceLineEndings("\n");
        var hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(style)));
        var page = new StringBuilder();
        page.Append("<!DOCTYPE html>\n<html lang=\"").Append(Safe(text.Language)).Append("\">\n<head>\n")
            .Append("<meta charset=\"utf-8\">\n")
            .Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-")
            .Append(hash).Append("'; base-uri 'none'; form-action 'none'\">\n")
            .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
            .Append("<meta name=\"referrer\" content=\"no-referrer\">\n")
            .Append("<title>").Append(Safe(text.Title)).Append("</title>\n")
            .Append("<style>").Append(style).Append("</style>\n</head>\n<body>\n")
            .Append("<h1>").Append(Safe(text.Title)).Append("</h1>\n")
            .Append("<p class=\"soft\"><time datetime=\"").Append(generatedAt.ToString("O", CultureInfo.InvariantCulture))
            .Append("\">").Append(Safe(text.Moment(generatedAt))).Append("</time></p>\n")
            .Append("<p class=\"soft\">").Append(Safe(text.Notice)).Append("</p>\n");
        foreach (var report in reports)
        {
            AppendReport(page, report, text);
        }
        return page.Append("</body>\n</html>\n").ToString();
    }

    private static void AppendReport(StringBuilder page, ToolReport report, HtmlReportText text)
    {
        page.Append("<section>\n<h2>").Append(Safe(text.Tool(report.Tool))).Append("</h2>\n<p class=\"soft\">")
            .Append(Safe(text.Summary(report))).Append("</p>\n");
        if (report.Items.Count == 0)
        {
            page.Append("<p>").Append(Safe(text.NoItems)).Append("</p>\n</section>\n");
            return;
        }
        page.Append("<ul>\n");
        foreach (var item in report.Items)
        {
            AppendItem(page, report.Tool, item, text);
        }
        page.Append("</ul>\n</section>\n");
    }

    private static void AppendItem(StringBuilder page, string tool, ReportItem item, HtmlReportText text)
    {
        var (title, detail) = text.Item(tool, item);
        var (kind, label) = item.Severity switch
        {
            Severity.Notable => ("notable", text.Notable),
            Severity.Unverified => ("unverified", text.Unverified),
            _ => ("info", text.Info),
        };
        page.Append("<li class=\"").Append(kind).Append("\"><span class=\"mark\">").Append(Safe(label))
            .Append("</span><strong>").Append(Safe(title)).Append("</strong>\n");
        if (detail.Length > 0)
        {
            page.Append("<p>").Append(Safe(detail)).Append("</p>\n");
        }
        var fields = item.Fields.Where(field => !string.IsNullOrEmpty(field.Value)).ToList();
        if (fields.Count > 0)
        {
            page.Append("<details><summary>").Append(Safe(text.Fields)).Append("</summary><dl>");
            foreach (var (name, value) in fields)
            {
                page.Append("<dt>").Append(Safe(name)).Append("</dt><dd>").Append(Safe(value)).Append("</dd>");
            }
            page.Append("</dl></details>");
        }
        page.Append("</li>\n");
    }

    private static string Safe(string? value) => HtmlEncoder.Default.Encode(UntrustedDisplayText.Neutralize(value));
}

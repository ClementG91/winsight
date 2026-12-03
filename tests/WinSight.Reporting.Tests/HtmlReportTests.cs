using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

using WinSight.Reporting;
using Xunit;

namespace WinSight.Reporting.Tests;

/// <summary>The page somebody else opens, made of values an attacker may have chosen.</summary>
public sealed class HtmlReportTests
{
    private const string Attack = "</title><script>alert(1)</script>\"'>\u202Eexe.txt\n<img src=x onerror=alert(1)>";
    private static readonly DateTimeOffset Taken = new(2026, 11, 1, 8, 30, 0, TimeSpan.Zero);

    [Fact]
    public void NoValueBecomesMarkup()
    {
        var html = HtmlReport.Render(
            [new ToolReport(Attack, Attack, [
                new ReportItem(Severity.Notable, Attack, Attack, new Dictionary<string, string?> { [Attack] = Attack }),
            ])],
            Taken);

        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain('\u202E', html);
        Assert.Equal(6, Regex.Count(html, "&lt;script&gt;"));
        Assert.Contains("\\u202Eexe.txt\\n", html, StringComparison.Ordinal);
    }

    /// <summary>The browser must refuse everything, except the one style sheet whose hash is right.</summary>
    [Fact]
    public void ThePolicyAllowsOnlyTheStyleSheetInThePage()
    {
        var html = HtmlReport.Render([], Taken);

        var style = Regex.Match(html, "<style>(.*)</style>", RegexOptions.Singleline).Groups[1].Value;
        var hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(style)));
        Assert.DoesNotContain('\r', style);
        Assert.Contains(
            $"content=\"default-src 'none'; style-src 'sha256-{hash}'; base-uri 'none'; form-action 'none'\"",
            html,
            StringComparison.Ordinal);
        Assert.DoesNotContain("style=\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("http:", html, StringComparison.Ordinal);
        Assert.DoesNotContain("https:", html, StringComparison.Ordinal);
    }

    [Fact]
    public void EveryItemShowsItsSeverityInWordsAndOnlyTheFieldsItHas()
    {
        var html = HtmlReport.Render(
            [
                new ToolReport("hosts", "3 entries", [
                    Item(Severity.Notable), Item(Severity.Unverified), Item(Severity.Info),
                ]),
                new ToolReport("dns", "nothing", []),
            ],
            Taken);

        Assert.Contains("<li class=\"notable\"><span class=\"mark\">Notable</span>", html, StringComparison.Ordinal);
        Assert.Contains("<li class=\"unverified\"><span class=\"mark\">Unverified</span>", html, StringComparison.Ordinal);
        Assert.Contains("<li class=\"info\"><span class=\"mark\">Info</span>", html, StringComparison.Ordinal);
        Assert.Equal(3, Regex.Count(html, "<dt>ip</dt><dd>1.1.1.1</dd>"));
        Assert.DoesNotContain("reason", html, StringComparison.Ordinal);
        Assert.Contains("<p>No item.</p>", html, StringComparison.Ordinal);
        Assert.Contains("2026-11-01 08:30:00Z", html, StringComparison.Ordinal);
    }

    [Fact]
    public void TheDashboardCanTranslateEveryWordAroundTheValues()
    {
        var html = HtmlReport.Render(
            [new ToolReport("hosts", "summary", [Item(Severity.Notable)])],
            Taken,
            new HtmlReportText
            {
                Language = "fr",
                Title = "Rapport",
                Notice = "Avis",
                Notable = "Important",
                Fields = "Champs",
                Tool = tool => $"outil {tool}",
                Summary = _ => "résumé",
                Moment = _ => "novembre",
                Item = (tool, item) => ($"{tool}:{item.Title}", "traduit"),
            });

        foreach (var expected in (string[])["lang=\"fr\"", ">Rapport<", ">Avis<", ">Important<", ">Champs<",
            ">outil hosts<", "r&#xE9;sum&#xE9;", ">hosts:t<", "<p>traduit</p>", ">novembre<"])
        {
            Assert.Contains(expected, html, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("summary</p>", html, StringComparison.Ordinal);
    }

    private static ReportItem Item(Severity severity) =>
        new(severity, "t", "d", new Dictionary<string, string?> { ["ip"] = "1.1.1.1", ["reason"] = null });
}

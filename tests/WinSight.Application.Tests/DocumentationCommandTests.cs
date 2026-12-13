using System.Text.RegularExpressions;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>The commands the current guides tell an operator to paste into PowerShell.</summary>
public sealed partial class DocumentationCommandTests
{
    private static readonly string RepositoryRoot = Path.GetFullPath(Path.Combine(
        AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

    /// <summary>
    /// In Windows PowerShell 5.1, <c>sc</c> is the alias of <c>Set-Content</c>: <c>sc query WinSightFirewall</c>
    /// writes a file named "query" instead of asking the service manager. The service controller is
    /// <c>sc.exe</c>. Dated validation records and the changelog keep what was run then and are not read.
    /// </summary>
    [Fact]
    public void NoCurrentGuideRunsTheScAliasInPowerShell()
    {
        var offending = new List<string>();
        foreach (var path in CurrentGuides())
        {
            var inPowerShell = false;
            var lines = File.ReadAllLines(path);
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i].Trim();
                if (line.StartsWith("```", StringComparison.Ordinal))
                {
                    inPowerShell = !inPowerShell && line[3..].Trim() is "powershell" or "pwsh" or "ps1" or "ps";
                    continue;
                }
                if ((inPowerShell && BareSc().IsMatch(line)) || InlineBareSc().IsMatch(line))
                {
                    offending.Add($"{Path.GetRelativePath(RepositoryRoot, path)}:{i + 1}: {line}");
                }
            }
        }

        Assert.True(offending.Count == 0, "Use sc.exe, not the sc alias:\n" + string.Join("\n", offending));
    }

    [Fact]
    public void InstallerExamplesUseTheProjectVersion()
    {
        var props = System.Xml.Linq.XDocument.Load(Path.Combine(RepositoryRoot, "Directory.Build.props"));
        var version = props.Descendants("Version").Single().Value;
        foreach (var guide in new[] { "CONTRIBUTING.md", "docs/INSTALLATION.md" })
        {
            var text = File.ReadAllText(Path.Combine(RepositoryRoot, guide));
            Assert.Contains($"winsight-v{version}-win-x64-setup.exe", text, StringComparison.Ordinal);
        }
    }

    private static IEnumerable<string> CurrentGuides()
    {
        var docs = Path.Combine(RepositoryRoot, "docs");
        var historical = new[]
        {
            Path.Combine(docs, "validation") + Path.DirectorySeparatorChar,
            Path.Combine(docs, "AUDIT.md"),
        };
        return Directory.EnumerateFiles(RepositoryRoot, "*.md", SearchOption.TopDirectoryOnly)
            .Where(path => !Path.GetFileName(path).Equals("CHANGELOG.md", StringComparison.OrdinalIgnoreCase))
            .Concat(Directory.EnumerateFiles(docs, "*.md", SearchOption.AllDirectories))
            .Where(path => !historical.Any(prefix => path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)));
    }

    [GeneratedRegex(@"(^|[;|&(]\s*)sc\s+(query|queryex|start|stop|delete|config|qc|create|failure)\b", RegexOptions.IgnoreCase)]
    private static partial Regex BareSc();

    [GeneratedRegex(@"`sc\s+(query|queryex|start|stop|delete|config|qc|create|failure)\b", RegexOptions.IgnoreCase)]
    private static partial Regex InlineBareSc();
}

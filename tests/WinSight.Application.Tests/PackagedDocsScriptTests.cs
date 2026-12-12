using System.Diagnostics;
using System.Text;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// The documents in a release package are written for the repository. The published v0.16.5 archives
/// held 53 links that led to files they do not contain. These run the scripts that place and check them.
/// </summary>
public sealed class PackagedDocsScriptTests : IDisposable
{
    private const string Commit = "548773667524c5ddd29770ce3bb299270315c746";

    private static readonly TimeSpan ScriptDeadline = TimeSpan.FromSeconds(240);

    private static readonly string RepositoryRoot = Path.GetFullPath(Path.Combine(
        AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

    private readonly string _directory = Directory.CreateTempSubdirectory("winsight-packaged-docs-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task EveryLocalLinkOfThePackagedDocumentsLeadsToAFileOfThePackage()
    {
        var copied = await Run("Copy-PackagedDocs.ps1", "-PackageRoot", _directory, "-Commit", Commit, "-Version", "1.2.3");
        Assert.True(copied.ExitCode == 0, copied.Output);

        var tested = await Run("Test-PackagedDocs.ps1", "-PackageRoot", _directory);

        Assert.True(tested.ExitCode == 0, tested.Output);
        Assert.Contains(", 0 missing.", tested.Output, StringComparison.Ordinal);
        foreach (var name in (string[])["INSTALLATION.md", "RECOVERY.md", "ADMINISTRATION.md", "SECURITY.md", "PRIVACY.md", "LICENSE"])
        {
            Assert.True(File.Exists(Path.Combine(_directory, name)), name);
        }

        var readme = File.ReadAllText(Path.Combine(_directory, "README.md"), Encoding.UTF8);
        Assert.StartsWith("> **This is the copy packaged with WinSight 1.2.3.**", readme, StringComparison.Ordinal);
        Assert.Contains("](DETECTIONS.md)", readme, StringComparison.Ordinal);
        Assert.Contains($"](https://github.com/ClementG91/winsight/blob/{Commit}/docs/THREAT_MODEL.md)", readme, StringComparison.Ordinal);
        Assert.Contains($"src=\"https://raw.githubusercontent.com/ClementG91/winsight/{Commit}/assets/screenshots/", readme, StringComparison.Ordinal);
        Assert.Contains("src=\"assets/branding/winsight-logo.png\"", readme, StringComparison.Ordinal);
        Assert.DoesNotContain("/blob/main/", readme, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OnlyTheLinksOfADocumentChange()
    {
        await Run("Copy-PackagedDocs.ps1", "-PackageRoot", _directory, "-Commit", Commit, "-Version", "1.2.3");

        var source = File.ReadAllText(Path.Combine(RepositoryRoot, "docs", "RECOVERY.md"), Encoding.UTF8);
        var packaged = File.ReadAllText(Path.Combine(_directory, "RECOVERY.md"), Encoding.UTF8);

        Assert.Equal(WithoutLinks(source), WithoutLinks(packaged));
    }

    [Fact]
    public async Task ALinkToAFileTheRepositoryDoesNotHaveStopsTheBuild()
    {
        var repository = Path.Combine(_directory, "repository");
        Directory.CreateDirectory(Path.Combine(repository, "assets", "branding"));
        Directory.CreateDirectory(Path.Combine(repository, "docs"));
        // What the packaged README's own introduction links to.
        foreach (var name in (string[])["LICENSE", "PRIVACY.md", "SECURITY.md", "docs/INSTALLATION.md",
            "docs/RECOVERY.md", "docs/ADMINISTRATION.md", "docs/DETECTIONS.md", "docs/MCP.md"])
        {
            File.WriteAllText(Path.Combine(repository, name), "text");
        }
        File.WriteAllText(Path.Combine(repository, "README.md"), "Read [this](docs/GONE.md).");

        var result = await Run("Copy-PackagedDocs.ps1", "-PackageRoot", Path.Combine(_directory, "package"),
            "-Commit", Commit, "-Version", "1.2.3", "-RepositoryRoot", repository);

        Assert.NotEqual(0, result.ExitCode);
        // Windows PowerShell breaks an error over lines of the console's width.
        Assert.Contains("docs/GONE.md",
            result.Output.ReplaceLineEndings(string.Empty), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("[a](docs/GONE.md)")]
    [InlineData("[a](docs/GONE.md#part)")]
    [InlineData("[a](docs/GONE.md \"title\")")]
    [InlineData("<img src=\"gone.png\" />")]
    [InlineData("![a](gone.png)")]
    [InlineData("[a](../outside.md)")]
    public async Task AMissingFileIsFound(string link)
    {
        File.WriteAllText(Path.Combine(_directory, "README.md"), link);

        var result = await Run("Test-PackagedDocs.ps1", "-PackageRoot", _directory);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("1 local links, 1 missing", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LinksThatNeedNoFileAreNotFollowed()
    {
        File.WriteAllText(Path.Combine(_directory, "README.md"),
            "[a](#part) [b](https://example.com/x.md) [c](mailto:a@example.com) [d](README.md#part)\n```\n[e](gone.md)\n```\n");

        var result = await Run("Test-PackagedDocs.ps1", "-PackageRoot", _directory);

        Assert.True(result.ExitCode == 0, result.Output);
        Assert.Contains("1 local links, 0 missing", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public void TheDocumentsAreFinalBeforeTheManifestTheSbomAndTheArchive()
    {
        var build = File.ReadAllText(Path.Combine(RepositoryRoot, "scripts", "Build-Release.ps1"));

        string[] expected =
        [
            "\"Copy-PackagedDocs.ps1\"", "\"Test-PackagedDocs.ps1\"", "Set-Content -LiteralPath $installManifest",
            "sbom-tool generate", "Compress-Archive", "$archiveHash = ", "installer\\WinSight.iss",
        ];
        var steps = expected.Select(step => build.IndexOf(step, StringComparison.Ordinal)).ToArray();

        Assert.DoesNotContain(-1, steps);
        Assert.Equal(steps.Order(), steps);
    }

    [Fact]
    public async Task TheReleasePageSaysWhatTheChangelogSaysWithLinksThatWorkThere()
    {
        var notes = Path.Combine(_directory, "notes.md");

        var result = await Run("New-ReleaseNotes.ps1", "-Version", "0.16.5", "-Commit", Commit, "-OutputPath", notes);

        Assert.True(result.ExitCode == 0, result.Output);
        var text = File.ReadAllText(notes, Encoding.UTF8);
        Assert.StartsWith("### Fixed", text, StringComparison.Ordinal);
        Assert.Contains($"](https://github.com/ClementG91/winsight/blob/{Commit}/docs/validation/", text, StringComparison.Ordinal);
        Assert.DoesNotContain("](docs/", text, StringComparison.Ordinal);
        Assert.DoesNotContain("## 0.16.4", text, StringComparison.Ordinal);
        Assert.Contains("winsight-v0.16.5-win-arm64.zip", text, StringComparison.Ordinal);
        Assert.Contains("not Authenticode-signed", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("9.9.9")]
    [InlineData("0.16")]
    public async Task AVersionTheChangelogDoesNotDescribeHasNoReleasePage(string version)
    {
        var notes = Path.Combine(_directory, "notes.md");

        var result = await Run("New-ReleaseNotes.ps1", "-Version", version, "-Commit", Commit, "-OutputPath", notes);

        Assert.NotEqual(0, result.ExitCode);
        Assert.False(File.Exists(notes));
    }

    private static string WithoutLinks(string text) =>
        System.Text.RegularExpressions.Regex.Replace(text, @"\]\([^)]*\)", "]()");

    private static async Task<(int ExitCode, string Output)> Run(string script, params string[] arguments)
    {
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
                "WindowsPowerShell", "v1.0", "powershell.exe"),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in (string[])
        [
            "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", Path.Combine(RepositoryRoot, "scripts", script), .. arguments,
        ])
        {
            start.ArgumentList.Add(argument);
        }
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        // A guard against a hung script; a cold Windows PowerShell on a loaded runner takes over a minute.
        using var deadline = new CancellationTokenSource(ScriptDeadline);
        try
        {
            await process.WaitForExitAsync(deadline.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            Assert.Fail($"{script} did not exit within {ScriptDeadline}. Output: {await output}{await error}");
        }
        return (process.ExitCode, await output + await error);
    }
}

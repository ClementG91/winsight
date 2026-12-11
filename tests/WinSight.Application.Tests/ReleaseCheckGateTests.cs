using System.Diagnostics;
using System.Text.Json;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// The release workflow publishes only after the required checks passed on the exact commit the tag
/// names. These run the gate script on recorded check-run lists, so every refusal is exercised, not
/// only the green case.
/// </summary>
public sealed class ReleaseCheckGateTests : IDisposable
{
    private const string Sha = "548773667524c5ddd29770ce3bb299270315c746";
    private const string OtherSha = "727b24c0000000000000000000000000000000aa";

    private static readonly string RepositoryRoot = Path.GetFullPath(Path.Combine(
        AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

    private readonly string _directory = Directory.CreateTempSubdirectory("winsight-release-gate-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task AllRequiredChecksPassedOnTheTagCommitAllowsPublishing()
    {
        var result = await Run(Green());

        Assert.Equal(0, result.ExitCode);
    }

    [Theory]
    [InlineData("failure")]
    [InlineData("cancelled")]
    [InlineData("skipped")]
    [InlineData("neutral")]
    [InlineData("timed_out")]
    [InlineData("action_required")]
    public async Task ARequiredCheckThatDidNotSucceedRefusesPublishing(string conclusion)
    {
        var runs = Green();
        runs[0] = Check(1, "build-test", "completed", conclusion);

        var result = await Run(runs);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("build-test", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARequiredCheckStillRunningAtTheDeadlineRefusesPublishing()
    {
        var runs = Green();
        runs[1] = Check(2, "Analyze (csharp)", "in_progress", null);

        var result = await Run(runs);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("Analyze (csharp)", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AMissingRequiredCheckRefusesPublishing()
    {
        var runs = Green();
        runs.RemoveAt(2);

        var result = await Run(runs);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("Analyze (actions)", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AGreenCheckOnAnotherCommitDoesNotCountForTheTag()
    {
        var runs = Green();
        runs[0] = Check(1, "build-test", "completed", "success", OtherSha);

        var result = await Run(runs);

        Assert.Equal(1, result.ExitCode);
    }

    [Fact]
    public async Task ARerunThatPassedAfterAFailureAllowsPublishing()
    {
        var runs = Green();
        runs.Add(Check(0, "build-test", "completed", "failure"));

        var result = await Run(runs);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task ARerunThatFailedAfterASuccessRefusesPublishing()
    {
        var runs = Green();
        runs.Add(Check(9, "build-test", "completed", "failure"));

        var result = await Run(runs);

        Assert.Equal(1, result.ExitCode);
    }

    [Fact]
    public async Task AnUnreadableCheckListRefusesPublishing()
    {
        var path = Path.Combine(_directory, "runs.json");
        File.WriteAllText(path, "{ not json");

        var result = await RunScript(path);

        Assert.NotEqual(0, result.ExitCode);
    }

    [Fact]
    public void PublishWaitsForTheGateOnTheTagCommit()
    {
        var workflow = File.ReadAllText(Path.Combine(RepositoryRoot, ".github", "workflows", "release.yml"))
            .Replace("\r\n", "\n", StringComparison.Ordinal);

        Assert.Contains("    needs: [build, checks]\n", workflow, StringComparison.Ordinal);
        Assert.Contains("scripts/Test-ReleaseChecks.ps1", workflow, StringComparison.Ordinal);
        Assert.Contains("-Sha $env:RELEASE_SHA", workflow, StringComparison.Ordinal);
        Assert.Contains("RELEASE_SHA: ${{ github.sha }}", workflow, StringComparison.Ordinal);
        Assert.Contains("checks: read", workflow, StringComparison.Ordinal);
    }

    private static List<Dictionary<string, object?>> Green() =>
    [
        Check(1, "build-test", "completed", "success"),
        Check(2, "Analyze (csharp)", "completed", "success"),
        Check(3, "Analyze (actions)", "completed", "success"),
        Check(4, "Dependabot", "completed", "skipped"),
    ];

    private static Dictionary<string, object?> Check(
        long id, string name, string status, string? conclusion, string sha = Sha) => new()
        {
            ["id"] = id,
            ["name"] = name,
            ["head_sha"] = sha,
            ["status"] = status,
            ["conclusion"] = conclusion,
        };

    private Task<(int ExitCode, string Output)> Run(List<Dictionary<string, object?>> runs)
    {
        var path = Path.Combine(_directory, "runs.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new { total_count = runs.Count, check_runs = runs }));
        return RunScript(path);
    }

    private static readonly TimeSpan ScriptDeadline = TimeSpan.FromSeconds(240);

    private static async Task<(int ExitCode, string Output)> RunScript(string checkRunsPath)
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
        foreach (var argument in new[]
        {
            "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", Path.Combine(RepositoryRoot, "scripts", "Test-ReleaseChecks.ps1"),
            "-Sha", Sha, "-CheckRunsPath", checkRunsPath,
        })
        {
            start.ArgumentList.Add(argument);
        }
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        // A guard against a hung script, not a speed requirement: the script itself returns at once, but a
        // cold Windows PowerShell 5.1 on a loaded CI runner took more than 60 s to start (as CfaProviderContractTests
        // allows 240 s for the same reason).
        using var deadline = new CancellationTokenSource(ScriptDeadline);
        try
        {
            await process.WaitForExitAsync(deadline.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            Assert.Fail($"The gate script did not exit within {ScriptDeadline}. Output: {await output}{await error}");
        }
        return (process.ExitCode, await output + await error);
    }
}

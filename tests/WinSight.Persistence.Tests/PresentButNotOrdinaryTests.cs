using System.Diagnostics;

using Xunit;

namespace WinSight.Persistence.Tests;

/// <summary>
/// A command whose target exists but is not an ordinary file is not a missing file.
/// </summary>
/// <remarks>
/// Found on a real Windows 11 desktop: the Run value of Microsoft Teams points at
/// <c>%LOCALAPPDATA%\Microsoft\WindowsApps\MSTeams_8wekyb3d8bbwe\ms-teams.exe</c>, an app execution
/// alias. It is a reparse point, which the scanner rightly refuses to open, and the refusal ended up
/// reported as "file missing" - a false statement about a file that is there. The scanner still
/// does not follow the reparse point; it now says it could not verify the target instead.
/// A junction stands in for the alias here because creating one needs no privilege.
/// </remarks>
public sealed class PresentButNotOrdinaryTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "ws-reparse-" + Guid.NewGuid().ToString("N"));

    public PresentButNotOrdinaryTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort: a leftover temp folder must not fail the run.
        }
    }

    [Fact]
    public void AReparsePointIsNotReportedAsMissing()
    {
        var target = Directory.CreateDirectory(Path.Combine(_root, "target")).FullName;
        var link = Path.Combine(_root, "alias.exe");
        using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{target}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        })!)
        {
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }

        var resolution = CommandLine.ResolveExecutable($"\"{link}\" --start");

        Assert.Null(resolution.ImagePath);
        Assert.NotEqual(ImageResolutionStatus.FileMissing, resolution.Status);
        Assert.Equal(ImageResolutionStatus.Unresolved, resolution.Status);
    }

    [Fact]
    public void ATrulyAbsentFileIsStillMissing()
    {
        var resolution = CommandLine.ResolveExecutable($"\"{Path.Combine(_root, "gone.exe")}\" --start");

        Assert.Equal(ImageResolutionStatus.FileMissing, resolution.Status);
    }
}

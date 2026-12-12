using System.IO;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>The save window already asked before a file is replaced: what is left is to lose nothing.</summary>
public sealed class DashboardExportWriteTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("winsight-export-").FullName;

    private string Report => Path.Combine(_directory, "report.html");

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public void ANewReportIsWrittenAndAConfirmedOneReplaced()
    {
        DashboardExport.Write(Report, "first, which is longer"u8.ToArray());
        DashboardExport.Write(Report, "second"u8.ToArray());

        Assert.Equal("second", File.ReadAllText(Report));
        Assert.Equal([Report], Directory.GetFiles(_directory));
    }

    [Fact]
    public void AReportInUseIsLeftWholeAndNothingIsLeftBesideIt()
    {
        File.WriteAllText(Report, "previous");
        using (new FileStream(Report, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.ThrowsAny<SystemException>(() => DashboardExport.Write(Report, "new"u8.ToArray()));
        }

        Assert.Equal("previous", File.ReadAllText(Report));
        Assert.Equal([Report], Directory.GetFiles(_directory));
    }

    [Fact]
    public void AReadOnlyReportIsNotReplaced()
    {
        File.WriteAllText(Report, "previous");
        File.SetAttributes(Report, FileAttributes.ReadOnly);
        try
        {
            Assert.Throws<UnauthorizedAccessException>(() => DashboardExport.Write(Report, "new"u8.ToArray()));
            Assert.Equal("previous", File.ReadAllText(Report));
            Assert.Equal([Report], Directory.GetFiles(_directory));
        }
        finally
        {
            File.SetAttributes(Report, FileAttributes.Normal);
        }
    }

    [Fact]
    public void AMissingFolderIsAnErrorTheWindowReports()
    {
        Assert.Throws<DirectoryNotFoundException>(
            () => DashboardExport.Write(Path.Combine(_directory, "gone", "report.html"), "new"u8.ToArray()));
    }

    // A file of two names stands for a redirected one: making a symbolic link needs a right an ordinary
    // account does not have, and both lead the same bytes to a second path.
    [Fact]
    public void AFileAlsoReachedByAnotherNameKeepsItsContent()
    {
        var elsewhere = Path.Combine(_directory, "elsewhere.txt");
        File.WriteAllText(elsewhere, "not a report");
        Assert.True(CreateHardLink(Report, elsewhere, 0));

        DashboardExport.Write(Report, "report"u8.ToArray());

        Assert.Equal("report", File.ReadAllText(Report));
        Assert.Equal("not a report", File.ReadAllText(elsewhere));
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW",
        CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CreateHardLink(string name, string existing, nint security);
}

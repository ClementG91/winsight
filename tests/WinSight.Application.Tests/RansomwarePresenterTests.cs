using WinSight.Application;
using WinSight.Ransomware;

using Xunit;

namespace WinSight.Application.Tests;

public sealed class RansomwarePresenterTests
{
    [Theory]
    [InlineData(RansomwareSignalKind.CanaryTouched, "RansomwareCanaryTouched")]
    [InlineData(RansomwareSignalKind.Rename, "RansomwareBurstDetected")]
    [InlineData(RansomwareSignalKind.Delete, "RansomwareBurstDetected")]
    [InlineData(RansomwareSignalKind.HighEntropyWrite, "RansomwareBurstDetected")]
    public void AlertMessageKey_MapsKindToMessage(RansomwareSignalKind kind, string expected) =>
        Assert.Equal(expected, RansomwarePresenter.AlertMessageKey(kind));

    [Theory]
    [InlineData(RansomwareSignalKind.CanaryTouched, true)]
    [InlineData(RansomwareSignalKind.Rename, false)]
    [InlineData(RansomwareSignalKind.Delete, false)]
    public void IsCritical_OnlyATouchedCanaryIsTheLoudestCase(RansomwareSignalKind kind, bool expected) =>
        Assert.Equal(expected, RansomwarePresenter.IsCritical(kind));

    [Theory]
    [InlineData(@"C:\Users\someone\Documents\Private\payroll.xlsx", "payroll.xlsx")]
    [InlineData(null, "")]
    public void TheBalloonShowsTheFileNameOnly_NeverTheDirectoryTree(string? path, string expected) =>
        Assert.Equal(expected, RansomwarePresenter.BalloonFile(path));

    [Fact]
    public void RansomwareHost_CreateDefault_DoesNoWorkUntilStarted()
    {
        using var monitor = RansomwareHost.CreateDefault();

        Assert.NotNull(monitor);
        Assert.Empty(monitor.Canaries); // nothing planted until Start()
    }
}

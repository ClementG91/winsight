using WinSight.Application;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>One notification, whatever the number of new applications.</summary>
[Collection(LocalizationCollection.Name)]
public sealed class NetworkAppBalloonTests
{
    private static NetworkApp App(string app, NetworkAppTrust trust) => new(app, app, app, trust, null);

    private static NetworkAppBalloon Compose(params NetworkApp[] apps) =>
        NetworkAppBalloon.Compose(new(apps, null), LocalizationManager.Instance, _ => "Claude");

    [Theory]
    [InlineData(NetworkAppTrust.Signed, false)]
    [InlineData(NetworkAppTrust.Unverified, false)]
    [InlineData(NetworkAppTrust.Unsigned, true)]
    public void OnlyAnUnsignedApplicationIsAWarning(NetworkAppTrust trust, bool warn) =>
        Assert.Equal(warn, Compose(App("a.exe", NetworkAppTrust.Signed), App("b.exe", trust)).Warn);

    [Fact]
    public void ThreeAreNamedAndTheRestAreCounted()
    {
        var lines = Compose(
            [.. Enumerable.Range(0, 5).Select(i => App($@"C:\{i}.exe", NetworkAppTrust.Signed))]).Body
            .Split(Environment.NewLine);

        Assert.Equal(4, lines.Length);
        Assert.StartsWith("0.exe - ", lines[0], StringComparison.Ordinal);
        Assert.Contains("2", lines[3], StringComparison.Ordinal);
    }

    [Fact]
    public void AStoreAppKeepsItsFamilyBesideTheNameItChose() =>
        Assert.StartsWith(
            "Claude (Claude_pzs8sxrjxfjjc) - ",
            Compose(App("Claude_pzs8sxrjxfjjc", NetworkAppTrust.Package)).Body,
            StringComparison.Ordinal);

    [Fact]
    public void AFileNameCannotReorderTheText() =>
        Assert.DoesNotContain('‮', Compose(App("C:\a‮gpj.exe", NetworkAppTrust.Unsigned)).Body);

    [Fact]
    public void LearningSaysHowMany()
    {
        var balloon = NetworkAppBalloon.Compose(new([], 42), LocalizationManager.Instance, _ => null);

        Assert.False(balloon.Warn);
        Assert.Contains("42", balloon.Body, StringComparison.Ordinal);
    }
}

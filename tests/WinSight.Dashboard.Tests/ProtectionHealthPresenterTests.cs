using WinSight.Application;

using Xunit;

namespace WinSight.Dashboard.Tests;

[Collection(LocalizationCollection.Name)]
public sealed class ProtectionHealthPresenterTests
{
    private static readonly MonitorHealth[] EveryMonitor =
    [
        GuardianHost.Health(started: false, startFailed: false, default),
        MonitorHealth.For("Camera/Mic", enabled: true, armed: 3, requested: 3),
        RansomwareHost.Health(null, requestedWhenOff: 6),
        NetworkAppWatch.Health(null),
        MonitorHealth.For("Attribution", enabled: true, armed: 1, requested: 1),
    ];

    [Fact]
    public void EachMonitorGetsALineNamingItsStateAndCoverage() => InLanguage("en", () =>
    {
        Assert.Equal("Guardian: active - 40/40", Line("Guardian", armed: 40, requested: 40));
        Assert.Equal("Ransomware: partial - 2/6", Line("Ransomware", armed: 2, requested: 6));
        Assert.Equal("Ransomware: partial - 6/6, events were dropped", Line("Ransomware", armed: 6, requested: 6, lost: true));
        Assert.Equal("Guardian: failed - watching none of 40", Line("Guardian", armed: 0, requested: 40));
        Assert.Equal("Camera/Mic: off", Line("Camera/Mic", armed: 0, requested: 1, enabled: false));
    });

    [Theory]
    [InlineData("fr")]
    [InlineData("es")]
    public void EveryMonitorNameAndStateIsTranslated(string language)
    {
        var english = Lines("en");
        var translated = Lines(language);

        Assert.Equal(EveryMonitor.Length, translated.Length);
        Assert.All(english.Zip(translated), pair => Assert.NotEqual(pair.First, pair.Second));
    }

    [Fact]
    public void EveryStateHasItsOwnHeadingAndDot()
    {
        var states = Enum.GetValues<ProtectionState>();
        InLanguage("fr", () =>
        {
            Assert.Equal(states.Length, states.Select(ProtectionHealthPresenter.Heading).Distinct().Count());
            Assert.All(states, state => Assert.DoesNotContain("ProtectionHealth", ProtectionHealthPresenter.Heading(state), StringComparison.Ordinal));
        });
        Assert.Equal(states.Length, states.Select(ProtectionHealthPresenter.DotBrushKey).Distinct().Count());
        Assert.All(states, state => Assert.Contains(ProtectionHealthPresenter.DotBrushKey(state), HighContrastPalette.Keys));
    }

    private static string[] Lines(string language)
    {
        string[] lines = [];
        InLanguage(language, () => lines = [.. EveryMonitor.Select(ProtectionHealthPresenter.Line)]);
        return lines;
    }

    private static string Line(string name, int armed, int requested, bool enabled = true, bool lost = false) =>
        ProtectionHealthPresenter.Line(MonitorHealth.For(name, enabled, armed, requested, lost));

    private static void InLanguage(string language, Action check)
    {
        var original = LocalizationManager.Instance.CurrentCode;
        try
        {
            LocalizationManager.Instance.SetCulture(language);
            check();
        }
        finally
        {
            LocalizationManager.Instance.SetCulture(original);
        }
    }
}

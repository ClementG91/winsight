using System.Windows;
using System.Windows.Media;

using WinSight.Dashboard;
using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>
/// The dashboard follows Windows' high-contrast setting.
/// </summary>
/// <remarks>
/// <b>What it did before.</b> The palette is a set of hard-coded hex values - a reasonable way to keep
/// a card, a border and a button edge from drifting apart, and it meant the dashboard rendered
/// identically whatever the user had told Windows they needed. Turning on high contrast, which is
/// the setting people with low vision actually use, changed nothing: the same mid-slate text on the
/// same white surface.
/// </remarks>
[Collection(LocalizationCollection.Name)]
public sealed class HighContrastPaletteTests
{
    /// <summary>An application object carrying the shipped palette, without starting a UI.</summary>
    private static ResourceDictionary Designed()
    {
        HighContrastPalette.Forget();
        var application = new ResourceDictionary();
        foreach (var (key, index) in HighContrastPalette.Keys.Select((key, index) => (key, (byte)index)))
        {
            application[key] = new SolidColorBrush(Color.FromRgb(index, 0x63, 0xEB));
        }
        return application;
    }

    [Fact]
    public void HighContrastReplacesEveryDesignedBrushWithASystemOne()
    {
        var application = Designed();

        HighContrastPalette.Apply(application, highContrast: true);

        Assert.All(HighContrastPalette.Keys, key =>
            Assert.Contains(
                application[key],
                new object[]
                {
                    SystemColors.HighlightBrush, SystemColors.HighlightTextBrush,
                    SystemColors.WindowBrush, SystemColors.WindowTextBrush,
                }));
    }

    /// <summary>
    /// Leaving high contrast restores exactly what the product ships, not an approximation of it.
    /// </summary>
    [Fact]
    public void LeavingHighContrastRestoresTheDesignedPalette()
    {
        var application = Designed();
        var before = HighContrastPalette.Keys
            .ToDictionary(key => key, key => application[key]);

        HighContrastPalette.Apply(application, highContrast: true);
        HighContrastPalette.Apply(application, highContrast: false);

        Assert.All(HighContrastPalette.Keys, key =>
            Assert.Same(before[key], application[key]));
    }

    /// <summary>Every text colour and the surfaces it is written on.</summary>
    public static TheoryData<string, string> TextOnSurface => new()
    {
        { "TextBrush", "PageBrush" }, { "TextBrush", "SurfaceBrush" }, { "TextBrush", "AlternateRowBrush" },
        { "SubtleTextBrush", "PageBrush" }, { "SubtleTextBrush", "SurfaceBrush" },
        { "WarningTextBrush", "PageBrush" }, { "WarningTextBrush", "SurfaceBrush" }, { "WarningTextBrush", "WarningNoticeBrush" },
        { "DangerTextBrush", "PageBrush" }, { "NoticeTextBrush", "NoticeBrush" }, { "NoticeTextBrush", "PageBrush" },
        { "SelectionTextBrush", "SelectionBrush" },
        { "OnAccentBrush", "AccentBrush" }, { "OnAccentBrush", "DangerBrush" }, { "OnAccentBrush", "SuccessBrush" },
        { "HeaderTextBrush", "HeaderBrush" }, { "HeaderTextBrush", "HeaderControlBrush" },
        { "HeaderSubtleTextBrush", "HeaderBrush" }, { "HeaderSubtleTextBrush", "HeaderControlBrush" },
        { "HeaderOnBrush", "HeaderControlBrush" },
    };

    /// <summary>The 4.5:1 ratio WCAG asks for ordinary text, with the shipped colours.</summary>
    [Theory]
    [MemberData(nameof(TextOnSurface))]
    public void EveryTextIsReadableOnItsSurface(string text, string surface)
    {
        var colours = System.Text.RegularExpressions.Regex
            .Matches(AppXaml(), @"<SolidColorBrush x:Key=""(?<key>[^""]+)"" Color=""(?<colour>[^""]+)""")
            .ToDictionary(match => match.Groups["key"].Value, match => (Color)ColorConverter.ConvertFromString(match.Groups["colour"].Value));

        var (light, dark) = (Luminance(colours[text]), Luminance(colours[surface]));
        var ratio = (Math.Max(light, dark) + 0.05) / (Math.Min(light, dark) + 0.05);

        Assert.True(ratio >= 4.5, $"{text} on {surface} is {ratio:0.0}:1.");
    }

    /// <summary>Windows only guarantees contrast between the two colours of a pair.</summary>
    [Theory]
    [MemberData(nameof(TextOnSurface))]
    public void InHighContrastATextAndItsSurfaceAreAWindowsPair(string text, string surface)
    {
        var application = Designed();
        HighContrastPalette.Apply(application, highContrast: true);

        Assert.Contains((application[text], application[surface]), new (object, object)[]
        {
            (SystemColors.WindowTextBrush, SystemColors.WindowBrush),
            (SystemColors.HighlightTextBrush, SystemColors.HighlightBrush),
        });
    }

    private static double Luminance(Color colour)
    {
        static double Linear(byte channel) =>
            channel / 255.0 <= 0.04045 ? channel / 255.0 / 12.92 : Math.Pow(((channel / 255.0) + 0.055) / 1.055, 2.4);
        return (0.2126 * Linear(colour.R)) + (0.7152 * Linear(colour.G)) + (0.0722 * Linear(colour.B));
    }

    private static string AppXaml() => File.ReadAllText(Path.Combine(
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..")),
        "src", "WinSight.Dashboard", "App.xaml"));

    /// <summary>
    /// Every key the palette defines is covered. A brush added to App.xaml and forgotten here would
    /// stay hard-coded in high contrast, which is exactly the defect being fixed.
    /// </summary>
    [Fact]
    public void ThePaletteCoversEveryBrushTheApplicationDefines()
    {
        var declared = System.Text.RegularExpressions.Regex
            .Matches(AppXaml(), @"<SolidColorBrush x:Key=""(?<key>[^""]+)""")
            .Select(match => match.Groups["key"].Value)
            .ToArray();

        Assert.NotEmpty(declared);
        Assert.Equal(declared.Order(), HighContrastPalette.Keys.Order());
    }
}

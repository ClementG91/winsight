using System.Globalization;
using System.IO;
using System.Resources;
using System.Text;

using WinSight.Application;
using WinSight.Reporting;
using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>Comparisons and exported files in the language of the dashboard.</summary>
[Collection(LocalizationCollection.Name)]
public sealed class ChangePresentationTests : IDisposable
{
    private readonly LocalizationManager _text = LocalizationManager.Instance;
    private readonly string _previousLanguage = LocalizationManager.Instance.CurrentCode;

    public void Dispose() => Use(_previousLanguage);

    [Theory]
    [InlineData("en", "Added", "Modified", "Signed by: CN=A → CN=B")]
    [InlineData("fr", "Ajouté", "Modifié", "Signé par : CN=A → CN=B")]
    [InlineData("es", "Añadido", "Modificado", "Firmado por: CN=A → CN=B")]
    public void AChangeIsNamedByTheCheckItComesFrom(string language, string added, string modified, string signer)
    {
        Use(language);
        var check = DashboardTools.ForReport("persistence")!.Label;

        var items = Compare([Startup("Sync", "CN=A")], [Startup("Sync", "CN=B"), Startup("New", "CN=C")])
            .Select(item => DashboardFindingPresenter.Present("changes", item, _text))
            .ToList();

        var addition = Assert.Single(items, item => item.Title.StartsWith($"{added} · {check} · ", StringComparison.Ordinal));
        Assert.EndsWith("/New", addition.Title, StringComparison.Ordinal);
        Assert.Contains(@"C:\New.exe", addition.Detail, StringComparison.Ordinal);
        var modification = Assert.Single(items, item => item.Title.StartsWith($"{modified} · {check} · ", StringComparison.Ordinal));
        Assert.Equal(signer, modification.Detail);
    }

    [Fact]
    public void AVerdictAndALevelAreTranslatedAndAnAbsentValueSaysSo()
    {
        Use("fr");
        var before = Startup("Sync", "CN=A");
        var after = Startup("Sync", null, signature: "Unsigned") with { Severity = Severity.Notable };

        var detail = DashboardFindingPresenter.Present("changes", Assert.Single(Compare([before], [after])), _text).Detail;

        Assert.Equal(
            $"Niveau : Information → À vérifier; Signature : {_text["SignatureStateSignedTrusted"]} → "
            + $"{_text["SignatureStateUnsigned"]}; Signé par : CN=A → aucun",
            detail);
    }

    [Theory]
    [InlineData("missing", "Aucune référence enregistrée")]
    [InlineData("unreadable", "La référence enregistrée est illisible")]
    public void WithoutAReferenceTheRowSaysWhatToDo(string reason, string title)
    {
        Use("fr");
        var presented = DashboardFindingPresenter.Present(
            "changes", Line(("kind", SystemReference.UnavailableKind), ("reason", reason)), _text);

        Assert.Equal((title, _text["ReferenceNeeded"]), (presented.Title, presented.Detail));
    }

    [Theory]
    [InlineData("before", "ChangeIncompleteBefore")]
    [InlineData("after", "ChangeIncompleteAfter")]
    [InlineData("both", "ChangeIncompleteBoth")]
    public void AnIncompleteReadingSaysWhichSide(string side, string resource)
    {
        Use("es");
        var presented = DashboardFindingPresenter.Present(
            "changes", Line(("kind", ReportComparison.Coverage), ("tool", "firewall"), ("incomplete", side)), _text);

        Assert.Contains(DashboardTools.ForReport("firewall")!.Label, presented.Title, StringComparison.Ordinal);
        Assert.Equal(_text[resource], presented.Detail);
    }

    /// <summary>A field added to the comparison without its name would show its English identifier.</summary>
    [Fact]
    public void EveryComparedFieldHasANameInEveryLanguage()
    {
        var resources = new ResourceManager("WinSight.Dashboard.Localization.Strings", typeof(LocalizationManager).Assembly);

        Assert.All(ReportComparison.ComparedFields, field => Assert.False(string.IsNullOrEmpty(
            resources.GetString($"ChangeField{char.ToUpperInvariant(field[0])}{field[1..]}", CultureInfo.InvariantCulture))));
    }

    [Fact]
    public void TheFileNameDecidesTheFormat()
    {
        Use("fr");
        ToolReport[] reports = [new("persistence", "english summary", [Startup("Sync", "CN=A")])];
        string Render(string name) => Encoding.UTF8.GetString(
            DashboardExport.Render(name, reports, DateTimeOffset.UtcNow, _text));

        var html = Render("a.HTML");
        Assert.Contains("<html lang=\"fr\">", html, StringComparison.Ordinal);
        Assert.Contains("Rapport WinSight", html, StringComparison.Ordinal);
        Assert.DoesNotContain("english summary", html, StringComparison.Ordinal);
        // A French spreadsheet splits on semicolons.
        Assert.Contains("\"tool\";\"severity\";", Render("a.csv"), StringComparison.Ordinal);
        Assert.StartsWith("{", Render("a.json"), StringComparison.Ordinal);
        Assert.Single(ReportReader.Read(new MemoryStream(Encoding.UTF8.GetBytes(Render("a")))).Reports);
    }

    private void Use(string language)
    {
        _text.SetCulture(language, remember: false);
        DashboardTools.Reload();
    }

    private static IReadOnlyList<ReportItem> Compare(ReportItem[] before, ReportItem[] after) =>
        ReportComparison.Compare(
            [new ToolReport("persistence", "s", before)],
            DateTimeOffset.UtcNow,
            [new ToolReport("persistence", "s", after)]).Items;

    private static ReportItem Startup(string name, string? signer, string signature = "SignedTrusted") =>
        new(Severity.Info, $"RunKey/{name}", "d", new Dictionary<string, string?>
        {
            ["vector"] = "RunKey",
            ["location"] = "HKCU",
            ["name"] = name,
            ["image"] = $@"C:\{name}.exe",
            ["signature"] = signature,
            ["signer"] = signer,
        });

    private static ReportItem Line(params (string Name, string? Value)[] fields) =>
        new(Severity.Unverified, "t", "d", fields.ToDictionary(field => field.Name, field => field.Value));
}

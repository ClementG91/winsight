using System.Collections;
using System.Globalization;
using System.Resources;
using WinSight.Firewall;
using WinSight.Persistence;
using WinSight.Application;

using Xunit;

namespace WinSight.Dashboard.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class LocalizationCollection
{
    public const string Name = "dashboard-localization";
}

[Collection(LocalizationCollection.Name)]
public sealed class LocalizationTests
{
    [Fact]
    public void SupportedLanguages_ContainsEnglishFrenchAndSpanish()
    {
        var codes = LocalizationManager.Instance.SupportedLanguages.Select(language => language.Code);

        Assert.Equal(["en", "fr", "es"], codes);
    }

    [Theory]
    [InlineData("en", "Overview")]
    [InlineData("fr-FR", "Vue d’ensemble")]
    [InlineData("es-ES", "Vista general")]
    public void CultureSwitch_LocalizesTheCompleteToolCatalog(string culture, string expectedOverview)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            DashboardTools.Reload();

            Assert.Equal(expectedOverview, DashboardTools.ForCommand("all")?.Label);
            Assert.All(DashboardTools.All, tool =>
            {
                Assert.False(string.IsNullOrWhiteSpace(tool.Label));
                Assert.False(string.IsNullOrWhiteSpace(tool.ShortDescription));
                Assert.False(string.IsNullOrWhiteSpace(tool.Description));
                Assert.False(string.IsNullOrWhiteSpace(tool.Guidance));
                Assert.DoesNotContain("[Tool", tool.Label, StringComparison.Ordinal);
            });
        }
        finally
        {
            localization.SetCulture(original);
            DashboardTools.Reload();
        }
    }

    /// <summary>A sentence that sends the reader to a check box has to call it what the check box says.</summary>
    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void TheFirewallHintNamesTheFilterByItsLabel(string culture)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            Assert.Contains(localization["FlaggedOnly"], localization["FirewallControlsHint"], StringComparison.Ordinal);
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("de-DE")]
    [InlineData("invalid")]
    public void NormalizeCode_UsesEnglishForUnsupportedCultures(string? culture)
    {
        Assert.Equal("en", LocalizationManager.NormalizeCode(culture));
    }

    [Theory]
    [InlineData("fr")]
    [InlineData("es")]
    public void SatelliteResource_TranslatesEveryNeutralKey(string cultureName)
    {
        var resources = new ResourceManager(
            "WinSight.Dashboard.Localization.Strings",
            typeof(LocalizationManager).Assembly);
        var neutral = resources.GetResourceSet(CultureInfo.InvariantCulture, true, false);
        var localized = resources.GetResourceSet(CultureInfo.GetCultureInfo(cultureName), true, false);

        Assert.NotNull(neutral);
        Assert.NotNull(localized);
        foreach (DictionaryEntry entry in neutral)
        {
            var key = Assert.IsType<string>(entry.Key);
            Assert.False(
                string.IsNullOrWhiteSpace(localized.GetString(key)),
                $"Missing {cultureName} localization for resource '{key}'.");
        }
    }

    /// <summary>
    /// Keys whose translation is deliberately byte-identical to English, and why. Everything here is
    /// either a pure format string with no prose, or a Windows proper noun that must not be
    /// translated because it names a real registry key or mechanism an operator will search for.
    /// </summary>
    private static readonly HashSet<string> DeliberatelyUntranslated = new(StringComparer.Ordinal)
    {
        // Pure format strings: placeholders and punctuation only, no words to translate.
        "AntivirusStateGroup",
        "ChangeTitle",
        "ChangeValue",
        "ConnectionProcessState",
        "ExtensionOriginDetail",
        "FindingSelectionFormat",
        "FirewallRuleTitle",
        "ModuleLoadedByProcess",
        "ProcessWithPid",
        "ProgressFormat",
        "RemoteAccessTitle",
        "RemoteSettingFormat",
        "ResultsSummary",
        "SensorItemTitle",
        "UsageByteUnits", // Spanish writes B, KB, MB as English does
        "UsageChartTitle",
        "UsageReadout",
        // Windows mechanism names. Translating these would stop an operator finding them in
        // regedit, Autoruns or Microsoft's own documentation.
        "PersistenceVectorActiveSetup",
        "PersistenceVectorBootExecute",
        "PersistenceVectorWinlogon",
        // Words that are genuinely spelled the same in the target language.
        "ChangeFieldSignature",
        "ChangeFieldVersion",
        "InfoSeverity",
        "NetConfigProxy",
        "ProtectionHealthActive", // "Protection active" reads the same in French
        "RemoteSetting_control", // "control" is the same word in Spanish
        "RemoteSetting_port", // "port" is the same word in French
        "RemoteSetting_service", // "service" is the same word in French
        "RemoteValue_manual", // "manual" is the same word in Spanish
        "SensorMicrophone",
        "SignatureStateLabel", // "Signature" is the same word in French
    };

    /// <summary>
    /// The sibling test only proves a translation is non-empty. Copying the English string into
    /// fr/es satisfies that while shipping an untranslated UI, so a new key can rot in silently.
    /// This pins the identical set: a new untranslated key fails, and a key that later gets a real
    /// translation must be removed from the list, which keeps the list from becoming a dumping
    /// ground.
    /// </summary>
    /// <summary>
    /// A translation must keep exactly the format placeholders of the English string.
    /// </summary>
    /// <remarks>
    /// A translated string that drops or adds a <c>{n}</c> does not fail at build time; it throws
    /// <see cref="FormatException"/> the first time a French or Spanish user reaches that message - a
    /// crash in, for example, the confirmation that tells them how to undo a Block. This turns that
    /// runtime crash into a failing test.
    /// </remarks>
    [Theory]
    [InlineData("fr")]
    [InlineData("es")]
    public void SatelliteResource_KeepsEveryFormatPlaceholder(string cultureName)
    {
        var resources = new ResourceManager(
            "WinSight.Dashboard.Localization.Strings",
            typeof(LocalizationManager).Assembly);
        var neutral = resources.GetResourceSet(CultureInfo.InvariantCulture, true, false);
        var localized = resources.GetResourceSet(CultureInfo.GetCultureInfo(cultureName), true, false);
        Assert.NotNull(neutral);
        Assert.NotNull(localized);

        var mismatched = new List<string>();
        foreach (DictionaryEntry entry in neutral)
        {
            var key = (string)entry.Key;
            if (entry.Value is not string english || localized.GetString(key) is not { } translated)
            {
                continue;
            }
            if (!Placeholders(english).SetEquals(Placeholders(translated)))
            {
                mismatched.Add(key);
            }
        }

        Assert.True(
            mismatched.Count == 0,
            $"These {cultureName} strings do not keep the English format placeholders: {string.Join(", ", mismatched)}");
    }

    /// <summary>Guards the parser: one that matched nothing would make the parity test pass for anything.</summary>
    [Fact]
    public void PlaceholderParsing_RecognisesIndexedAndFormattedItemsButNotEscapedBraces()
    {
        Assert.Equal(["0", "1", "2"], Placeholders("a {0} b {1:N0} c {2,-8} d {{3}}").Order());
        Assert.Contains("0", Placeholders(LocalizationManager.Instance.GetOrFallback("AlertBlocked", string.Empty)));
    }

    private static HashSet<string> Placeholders(string text) =>
        [.. System.Text.RegularExpressions.Regex
            .Matches(text, @"(?<!\{)\{(\d+)(?:[,:][^{}]*)?\}(?!\})")
            .Select(match => match.Groups[1].Value)];

    [Theory]
    [InlineData("fr")]
    [InlineData("es")]
    public void SatelliteResource_HasNoUndeclaredUntranslatedString(string cultureName)
    {
        var resources = new ResourceManager(
            "WinSight.Dashboard.Localization.Strings",
            typeof(LocalizationManager).Assembly);
        var neutral = resources.GetResourceSet(CultureInfo.InvariantCulture, true, false);
        var localized = resources.GetResourceSet(CultureInfo.GetCultureInfo(cultureName), true, false);

        Assert.NotNull(neutral);
        Assert.NotNull(localized);

        var undeclared = new List<string>();
        foreach (DictionaryEntry entry in neutral)
        {
            var key = (string)entry.Key;
            if (entry.Value is not string english || localized.GetString(key) is not { } translated)
            {
                continue;
            }
            if (string.Equals(english, translated, StringComparison.Ordinal)
                && !DeliberatelyUntranslated.Contains(key))
            {
                undeclared.Add($"{key} = \"{english}\"");
            }
        }

        // Deliberately one-directional. The reverse check - "this key is in the list but is now
        // translated, so remove it" - cannot be done per-culture against a set that is the union of
        // both languages: a word identical in French and translated in Spanish would fail it for no
        // reason. A slightly generous list is a hygiene matter; an untranslated string reaching a
        // user is the defect worth failing on.
        Assert.True(
            undeclared.Count == 0,
            $"These {cultureName} strings are identical to English but not declared deliberate. "
            + "Translate them, or add them to DeliberatelyUntranslated with a reason: "
            + string.Join("; ", undeclared));
    }

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void StructuredSecurityEnums_HaveExplicitLocalizedLabels(string culture)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            Assert.All(Enum.GetNames<AutostartVector>(), name =>
                Assert.NotEqual("missing", localization.GetOrFallback($"PersistenceVector{name}", "missing")));
            Assert.All(Enum.GetNames<PersistenceStatus>(), name =>
                Assert.NotEqual("missing", localization.GetOrFallback($"PersistenceStatus{name}", "missing")));
            Assert.All(Enum.GetNames<FirewallDirection>(), name =>
                Assert.NotEqual("missing", localization.GetOrFallback($"FirewallDirection{name}", "missing")));
            Assert.All(Enum.GetNames<FirewallAction>(), name =>
                Assert.NotEqual("missing", localization.GetOrFallback($"FirewallAction{name}", "missing")));
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    [Theory]
    [InlineData(
        "fr",
        "Le filtrage est activé. Les blocages enregistrés filtrent désormais le trafic sortant.",
        "La demande est terminée, mais aucun filtrage actif n'a été observé. Vérifiez l'état du pare-feu avant de vous fier aux blocages enregistrés.")]
    [InlineData(
        "es",
        "El filtrado está activado. Los bloqueos guardados ya filtran el tráfico saliente.",
        "La solicitud terminó, pero no se observó filtrado activo. Compruebe el estado del firewall antes de confiar en los bloqueos guardados.")]
    public void FirewallRuntimeTruthfulness_UsesCorrectFrenchAndSpanishWording(
        string culture,
        string expectedActive,
        string expectedNotActive)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            Assert.Equal(expectedActive, localization["FirewallEnforcementEnabled"]);
            Assert.Equal(expectedNotActive, localization["FirewallEnforcementNotActive"]);
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    [Theory]
    [InlineData("en", "Filtering active")]
    [InlineData("fr", "Filtrage actif")]
    [InlineData("es", "Filtrado activo")]
    public void FirewallActiveControlLabel_IsShortAndLocalized(string culture, string expected)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            Assert.Equal(expected, localization["FirewallEnforcementActiveLabel"]);
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    [Theory]
    [InlineData(
        "en",
        "Turn off outbound filtering and lift every WinSight block? Nothing will be blocked until you turn filtering on again.",
        "The service answers, and filtering is off: rules are saved but nothing is blocked.",
        "The service answers, and filtering by application is active.")]
    [InlineData(
        "fr",
        "Désactiver le filtrage et lever tous les blocages WinSight ? Rien ne sera bloqué tant que vous n’aurez pas réactivé le filtrage.",
        "Le service répond, et le filtrage est désactivé : les règles sont enregistrées mais rien n’est bloqué.",
        "Le service répond, et le filtrage par application est actif.")]
    [InlineData(
        "es",
        "¿Desactivar el filtrado y levantar todos los bloqueos de WinSight? No se bloqueará nada hasta que vuelva a activar el filtrado.",
        "El servicio responde y el filtrado está desactivado: las reglas se guardan pero no se bloquea nada.",
        "El servicio responde y el filtrado por aplicación está activo.")]
    public void FirewallTrustBoundaryText_UsesFilteringAndReachabilitySemantics(
        string culture,
        string expectedEmergencyConfirmation,
        string expectedAuditOnly,
        string expectedEnforcing)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            Assert.Equal(expectedEmergencyConfirmation, localization["FirewallEmergencyConfirm"]);
            Assert.Equal(expectedAuditOnly, localization["OutboundFirewallAuditOnly"]);
            Assert.Equal(expectedEnforcing, localization["OutboundFirewallEnforcing"]);
            Assert.DoesNotContain("installed", localization["OutboundFirewallAuditOnly"], StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("installé", localization["OutboundFirewallAuditOnly"], StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("instalado", localization["OutboundFirewallAuditOnly"], StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    /// <summary>The page says how many checks it runs, so a check added to it must change the sentence.</summary>
    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void TheOverviewAnnouncesTheChecksItReallyRuns(string culture)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);

            Assert.Contains($" {Adapters.OverviewCommands.Count} ", localization["ToolOverviewDescription"], StringComparison.Ordinal);
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    [Theory]
    [InlineData("en", "Windows security", "Core isolation", "Controlled Folder Access")]
    [InlineData("fr", "Sécurité Windows", "Isolation du noyau", "Accès contrôlé aux dossiers")]
    [InlineData("es", "Seguridad de Windows", "Aislamiento del núcleo", "Acceso controlado a carpetas")]
    public void WindowsSecurityCopy_KeepsIndependentControlsDistinct(
        string culture,
        string expectedLabel,
        string coreIsolation,
        string controlledFolderAccess)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            DashboardTools.Reload();

            var tool = DashboardTools.ForCommand("integrity");
            Assert.NotNull(tool);
            Assert.Equal(expectedLabel, tool.Label);
            Assert.Contains(coreIsolation, tool.Guidance, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(controlledFolderAccess, tool.Guidance, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(coreIsolation, localization["CfaOff"], StringComparison.OrdinalIgnoreCase);
            Assert.Contains(controlledFolderAccess, localization["CfaOff"], StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            localization.SetCulture(original);
            DashboardTools.Reload();
        }
    }

    [Theory]
    [InlineData("en", "Save securely", "format is recognized")]
    [InlineData("fr", "Enregistrer en toute sécurité", "format est reconnu")]
    [InlineData("es", "Guardar de forma segura", "Se reconoce su formato")]
    public void VirusTotalSaveCopy_StatesWhatWasActuallyValidated(
        string culture,
        string expectedButton,
        string expectedSavedDetail)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);

            Assert.Equal(expectedButton, localization["VtSave"]);
            Assert.Contains(expectedSavedDetail, localization["VtSaved"], StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    [Theory]
    [InlineData("en", "requested mode", "effective runtime state", "service registration", "LocalSystem", "degraded", "installation")]
    [InlineData("fr", "mode demandé", "état effectif", "enregistrement du service", "LocalSystem", "dégradé", "installation")]
    [InlineData("es", "modo solicitado", "estado efectivo", "registro del servicio", "LocalSystem", "degradado", "instalacion")]
    public void FirewallGuidance_DistinguishesDesiredRuntimeAndWindowsTrustChecks(
        string culture,
        string desired,
        string effective,
        string registration,
        string localSystem,
        string degraded,
        string installation)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            var description = localization["ToolOutboundFirewallDescription"];
            var guidance = localization["ToolOutboundFirewallGuidance"];
            var unavailable = localization["OutboundFirewallUnavailable"];

            Assert.Contains(desired, description, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(effective, description, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(registration, guidance, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(localSystem, guidance, StringComparison.Ordinal);
            Assert.Contains(degraded, guidance, StringComparison.OrdinalIgnoreCase);
            var plainUnavailable = RemoveDiacritics(unavailable);
            Assert.Contains(installation, plainUnavailable, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("verif", plainUnavailable, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            localization.SetCulture(original);
        }
    }

    private static string RemoveDiacritics(string value) => string.Concat(
        value.Normalize(System.Text.NormalizationForm.FormD)
            .Where(character => System.Globalization.CharUnicodeInfo.GetUnicodeCategory(character)
                != System.Globalization.UnicodeCategory.NonSpacingMark));

    [Theory]
    [InlineData("en", "1 result shown · 1 needs attention", "2 results shown · 2 need attention")]
    [InlineData("fr", "1 résultat affiché · 1 à vérifier", "2 résultats affichés · 2 à vérifier")]
    [InlineData("es", "1 resultado mostrado · 1 requiere atención", "2 resultados mostrados · 2 requieren atención")]
    public void ResultSummary_UsesNaturalSingularAndPlural(
        string culture,
        string expectedSingular,
        string expectedPlural)
    {
        var localization = LocalizationManager.Instance;
        var original = localization.CurrentCode;
        try
        {
            localization.SetCulture(culture);
            Assert.Equal(expectedSingular, DashboardResultSummary.Format(localization, 1, 1));
            Assert.Equal(expectedPlural, DashboardResultSummary.Format(localization, 2, 2));
        }
        finally
        {
            localization.SetCulture(original);
        }
    }
}

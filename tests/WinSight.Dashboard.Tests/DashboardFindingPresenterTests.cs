using System.Collections;
using System.Globalization;
using System.Resources;
using WinSight.Reporting;
using Xunit;

namespace WinSight.Dashboard.Tests;

[Collection(LocalizationCollection.Name)]
public sealed class DashboardFindingPresenterTests
{
    [Theory]
    [InlineData("en", "Service or driver/WinSetupMon", "File missing")]
    [InlineData("fr", "Service ou pilote/WinSetupMon", "Fichier absent")]
    [InlineData("es", "Servicio o controlador/WinSetupMon", "Falta el archivo")]
    public void PersistencePresentation_LocalizesVectorAndStatus(
        string culture,
        string expectedTitle,
        string expectedStatus)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["vector"] = "Service",
                ["name"] = "WinSetupMon",
                ["expectedImage"] = @"C:\Windows\System32\drivers\WinSetupMon.sys",
                ["status"] = "FileMissing",
            });

            var result = DashboardFindingPresenter.Present("persistence", item, text);

            Assert.Equal(expectedTitle, result.Title);
            Assert.Contains(expectedStatus, result.Detail);
            Assert.Contains(@"C:\Windows\System32\drivers\WinSetupMon.sys", result.Detail);
        });
    }

    /// <summary>
    /// The rows about the analysis itself, not about a finding. Each page drew them as one of its own
    /// rows: "Unknown (PID ?)" for the loaded modules, an English title elsewhere.
    /// </summary>
    [Theory]
    [InlineData("acquisitionCoverage", "IncompleteReadTitle", "IncompleteReadDetail")]
    [InlineData("signatureCoverage", "SignatureCoverageTitle", "SignatureCoverageDetail")]
    [InlineData("evaluationMethod", "EvaluationMethodTitle", "EvaluationMethodDetail")]
    public void ARowAboutTheAnalysisReadsTheSameOnEveryPage(string kind, string title, string detail)
    {
        foreach (var culture in (string[])["en", "fr", "es"])
        {
            WithCulture(culture, text =>
            {
                var item = Item(Severity.Notable, new() { ["kind"] = kind, ["unknownSignatures"] = "3" });
                // The hosts file says which lines it could not read.
                foreach (var tool in DashboardTools.All.Where(tool => tool.ReportName != "hosts"))
                {
                    var result = DashboardFindingPresenter.Present(tool.ReportName, item, text);

                    Assert.Equal(text[title], result.Title);
                    Assert.Equal(text.Format(detail, "3"), result.Detail);
                }
            });
        }
    }

    /// <summary>
    /// The row saying which autostart surfaces could not be read without elevation was shown in
    /// English, followed by "verification error", as if it were an entry whose signature check failed.
    /// </summary>
    [Theory]
    [InlineData("en", "17", "Autostart locations not read", "17 location(s) could not be read")]
    [InlineData("fr", "17", "Emplacements de démarrage non lus", "17 emplacement(s) n’ont pas pu être lus")]
    [InlineData("es", "17", "Ubicaciones de inicio no leídas", "No se pudieron leer 17 ubicaciones")]
    [InlineData("fr", "0", "Emplacements de démarrage non lus", "Des emplacements n’ont pas pu être lus")]
    public void PersistencePresentation_SaysWhatCouldNotBeReadInEveryLanguage(
        string culture, string locations, string expectedTitle, string expectedDetail)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Unverified, new()
            {
                ["unreadableLocations"] = locations,
                ["unreadableSurfaces"] = "IFEO debuggers, Scheduled Tasks",
            });

            var result = DashboardFindingPresenter.Present("persistence", item, text);

            Assert.Equal(expectedTitle, result.Title);
            Assert.StartsWith(expectedDetail, result.Detail, StringComparison.Ordinal);
            Assert.Contains(
                $"{text["PersistenceVectorImageHijack"]}, {text["PersistenceVectorScheduledTask"]}", result.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain(text["PersistenceStatusVerificationError"], result.Detail, StringComparison.Ordinal);
        });
    }

    /// <summary>
    /// An Active Setup command that names no program (the <c>U</c> and <c>/UserInstall</c> stubs of
    /// a clean Windows) says so, rather than "verification error", in every language.
    /// </summary>
    [Theory]
    [InlineData("en", "Names no program, nothing runs")]
    [InlineData("fr", "Ne désigne aucun programme, rien ne s’exécute")]
    [InlineData("es", "No designa ningún programa, no se ejecuta nada")]
    public void PersistencePresentation_SaysWhenACommandNamesNoProgram(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["vector"] = "ActiveSetup",
                ["name"] = "{89820200-ECBD-11cf-8B85-00AA005B4340}",
                ["command"] = "U",
                ["status"] = "VerificationError",
                ["namesNoProgram"] = "true",
            });

            var result = DashboardFindingPresenter.Present("persistence", item, text);

            Assert.Contains(expected, result.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain(text["PersistenceStatusVerificationError"], result.Detail, StringComparison.Ordinal);
        });
    }

    /// <summary>
    /// An entry flagged for its command line shows the reason next to its signature verdict, in
    /// every language.
    /// </summary>
    /// <remarks>
    /// This presenter rebuilds the persistence line out of fields rather than reusing the report's
    /// own detail, so the command-line reason does not arrive here for free. Without it the
    /// dashboard would render a notable item as "Signature valid" and nothing else — the reassuring
    /// half of the finding, on precisely the entries the check exists to catch, which is the same
    /// misreading in the UI that the check removed from the report.
    /// </remarks>
    [Theory]
    [InlineData("en", "Signature valid", "per-user or temporary location")]
    [InlineData("fr", "Signature valide", "emplacement utilisateur ou temporaire")]
    [InlineData("es", "Firma válida", "ubicación de usuario o temporal")]
    public void PersistencePresentation_ShowsTheCommandLineReasonBesideAValidSignature(
        string culture,
        string expectedStatus,
        string expectedReason)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["vector"] = "ScheduledTask",
                ["name"] = "Updater",
                ["image"] = @"C:\Windows\System32\rundll32.exe",
                ["status"] = "SignatureValid",
                ["commandLineConcern"] = "PerUserPayload",
            });

            var result = DashboardFindingPresenter.Present("persistence", item, text);

            Assert.Contains(expectedStatus, result.Detail, StringComparison.Ordinal);
            Assert.Contains(expectedReason, result.Detail, StringComparison.Ordinal);
        });
    }

    /// <summary>An entry with nothing to say about its command line gains no trailing clause.</summary>
    [Fact]
    public void PersistencePresentation_SaysNothingExtraWhenTheCommandLineIsUnremarkable()
    {
        WithCulture("en", text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["vector"] = "ScheduledTask",
                ["name"] = "Updater",
                ["image"] = @"C:\Windows\System32\rundll32.exe",
                ["status"] = "SignatureValid",
            });

            var result = DashboardFindingPresenter.Present("persistence", item, text);

            Assert.EndsWith("[Signature valid]", result.Detail, StringComparison.Ordinal);
        });
    }

    [Theory]
    [InlineData("en", "Webcam/Browser", "In use now")]
    [InlineData("fr", "Caméra/Browser", "Utilisé actuellement")]
    [InlineData("es", "Cámara/Browser", "En uso ahora")]
    public void CameraPresentation_LocalizesSemanticsButPreservesApp(
        string culture,
        string expectedTitle,
        string expectedDetail)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["kind"] = "webcam",
                ["app"] = "Browser",
                ["active"] = "True",
            });

            var result = DashboardFindingPresenter.Present("camera-mic", item, text);

            Assert.Equal(expectedTitle, result.Title);
            Assert.Equal(expectedDetail, result.Detail);
        });
    }

    /// <summary>The readable name never replaces the family, which its publisher cannot choose.</summary>
    [Fact]
    public void CameraPresentation_ShowsTheStoreNameWithItsFamily() =>
        WithCulture("fr", text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["kind"] = "webcam",
                ["app"] = "Microsoft.WindowsCamera_8wekyb3d8bbwe",
                ["appName"] = "Caméra Windows",
            });

            Assert.Equal(
                "Caméra/Caméra Windows (Microsoft.WindowsCamera_8wekyb3d8bbwe)",
                DashboardFindingPresenter.Present("camera-mic", item, text).Title);
        });

    [Theory]
    [InlineData("en", "Camera/Mic/webcam turned on", "process: spy.exe (pid 9)")]
    [InlineData("fr", "Camera/Mic/caméra activée", "processus : spy.exe (pid 9)")]
    [InlineData("es", "Camera/Mic/cámara activada", "proceso: spy.exe (pid 9)")]
    public void CameraAlert_IsLocalizedAndNamesTheProcess(string culture, string title, string process) =>
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["source"] = "Camera/Mic",
                ["kind"] = "WebcamActivated",
                ["detail"] = @"C:\a\spy.exe | processes: spy.exe (pid 9)",
                ["app"] = @"C:\a\spy.exe",
                ["processes"] = "spy.exe (pid 9)",
            });

            var result = DashboardFindingPresenter.Present("alerts", item, text);

            Assert.Equal(title, result.Title);
            Assert.Equal($@"C:\a\spy.exe  [{process}]", result.Detail);
        });

    [Theory]
    [InlineData("en", "process not identified")]
    [InlineData("fr", "processus non identifié")]
    [InlineData("es", "proceso no identificado")]
    public void CameraAlert_SaysWhenNoProcessWasIdentified(string culture, string expected) =>
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["source"] = "Camera/Mic",
                ["kind"] = "MicrophoneActivated",
                ["app"] = "gone.exe",
                ["noProcess"] = "the process lookup failed",
            });

            Assert.Equal($"gone.exe  [{expected}]", DashboardFindingPresenter.Present("alerts", item, text).Detail);
        });

    [Theory]
    [InlineData("en", "Proxy (this user)", "127.0.0.1:8080  [on this computer, run by tool, which no trusted publisher signed]")]
    [InlineData("fr", "Proxy (cet utilisateur)", "127.0.0.1:8080  [sur ce PC, tenu par tool, qu’aucun éditeur de confiance n’a signé]")]
    [InlineData("es", "Proxy (este usuario)", "127.0.0.1:8080  [en este equipo, a cargo de tool, que ningún editor de confianza ha firmado]")]
    public void NetworkSetting_IsLocalizedAndKeepsItsValue(string culture, string title, string detail) =>
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["kind"] = "Proxy",
                ["scope"] = "user",
                ["subject"] = "*",
                ["value"] = "127.0.0.1:8080",
                ["concern"] = "LocalProxyUnsigned",
                ["process"] = "tool",
            });

            var result = DashboardFindingPresenter.Present("netconfig", item, text);

            Assert.Equal((title, detail), (result.Title, result.Detail));
        });

    [Fact]
    public void NetworkSetting_EveryKindAndConcernHasItsWords()
    {
        foreach (var culture in new[] { "en", "fr", "es" })
        {
            WithCulture(culture, text =>
            {
                string[] concerns =
                    ["PlainHttpScript", "LocalProxyIdle", "LocalProxyUnsigned", "LocalProxyUnverified", "LocalProxySigned"];
                var keys = Enum.GetNames<WinSight.NetConfig.NetworkSettingKind>()
                    .Concat(concerns.Select(concern => "Concern" + concern))
                    .Select(name => "NetConfig" + name);
                Assert.All(keys, key => Assert.NotEqual("missing", text.GetOrFallback(key, "missing")));
            });
        }
    }

    [Theory]
    [InlineData("en", "NewUnsignedApp", @"C:.exe", "first network use, not signed by a trusted publisher", @"C:.exe")]
    [InlineData("fr", "NewSignedApp", @"C:.exe  [CN=A]", "première utilisation du réseau, signée", @"C:.exe  [CN=A]")]
    [InlineData("es", "NewStoreApp", "Claude_pzs8sxrjxfjjc", "primer uso de la red, aplicación de la Store", "Claude_pzs8sxrjxfjjc")]
    [InlineData("fr", "NetworkAppsLearned", "42", "applications apprises", "Applications qui utilisaient déjà le réseau, apprises sans alerte : 42")]
    [InlineData("en", "NewAppsNotListed", "7", "more new applications", "Other new applications at the same time: 7. The Network usage tool lists them.")]
    [InlineData("en", "NewAppsNotListed", "many", "more new applications", "many")]
    public void NetworkAlert_IsLocalizedAndKeepsTheApplicationAsRecorded(
        string culture, string kind, string recorded, string title, string detail) =>
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["source"] = "Network",
                ["kind"] = kind,
                ["detail"] = recorded,
            });

            var result = DashboardFindingPresenter.Present("alerts", item, text);

            Assert.Equal(("Network/" + title, detail), (result.Title, result.Detail));
        });

    /// <summary>A missing end is said. It is not a use that never stopped.</summary>
    [Theory]
    [InlineData("en", "end not recorded")]
    [InlineData("fr", "fin non enregistrée")]
    [InlineData("es", "fin no registrado")]
    public void CameraHistory_SaysWhatWasNotRecorded(string culture, string expected) =>
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["kind"] = "mic",
                ["app"] = "call.exe",
                ["start"] = "2026-12-03T08:00:00.0000000+00:00",
            });

            Assert.EndsWith(expected, DashboardFindingPresenter.Present("camera-mic-history", item, text).Detail);
        });

    /// <summary>
    /// A row saying part of the data could not be read used to be drawn as "Microphone/Unknown, last
    /// used: unknown": a gap in the observation presented as an application.
    /// </summary>
    [Theory]
    [InlineData("camera-mic", "fr", "Données incomplètes")]
    [InlineData("camera-mic-history", "es", "Datos incompletos")]
    [InlineData("alerts", "en", "Incomplete data")]
    public void AnIncompleteReadIsNotDrawnAsAnApplication(string tool, string culture, string expected) =>
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new() { ["kind"] = "acquisitionCoverage" });

            Assert.Equal(expected, DashboardFindingPresenter.Present(tool, item, text).Title);
        });

    /// <summary>
    /// The line saying Windows no longer keeps its consent store is not a device use: drawn as one it
    /// read "Microphone, last used: unknown".
    /// </summary>
    [Theory]
    [InlineData("en", "Windows consent store not kept", "2 live use(s)")]
    [InlineData("fr", "Registre de consentement de Windows non tenu", "2 utilisation(s) en direct")]
    [InlineData("es", "Registro de consentimiento de Windows no actualizado", "2 uso(s) en directo")]
    public void AStaleConsentStoreIsNotDrawnAsADeviceUse(string culture, string title, string count) =>
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Unverified, new()
            {
                ["kind"] = "consentStoreNotKept",
                ["unrecordedLiveUses"] = "2",
            });

            var result = DashboardFindingPresenter.Present("camera-mic", item, text);

            Assert.Equal(title, result.Title);
            Assert.StartsWith(count, result.Detail, StringComparison.Ordinal);
        });

    [Theory]
    [InlineData("en", "No stop recorded since")]
    [InlineData("fr", "Aucun arrêt enregistré depuis le")]
    [InlineData("es", "Sin parada registrada desde el")]
    public void AUseLeftOpenBeforeBoot_IsNotShownAsInUse(string culture, string expected) =>
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Unverified, new()
            {
                ["kind"] = "mic",
                ["app"] = "call.exe",
                ["active"] = "True",
                ["startedBeforeBoot"] = "True",
                ["lastStart"] = "2026-06-05T16:42:26.0000000Z",
            });

            Assert.StartsWith(expected, DashboardFindingPresenter.Present("camera-mic", item, text).Detail);
        });

    /// <summary>
    /// Found on a real desktop: Discord's microphone use was titled with its whole path. The title
    /// now names the program and the path follows the detail, where a copy in the wrong folder shows.
    /// </summary>
    [Theory]
    [InlineData("camera-mic")]
    [InlineData("camera-mic-history")]
    public void ADesktopProgramIsTitledByNameAndItsPathFollowsTheDetail(string tool) =>
        WithCulture("en", text =>
        {
            const string path = @"C:\Users\me\AppData\Local\Discord\app-1.0.9218\Discord.exe";
            var item = Item(Severity.Info, new()
            {
                ["kind"] = "mic",
                ["app"] = path,
                ["start"] = "2026-12-03T08:00:00.0000000+00:00",
                ["lastStop"] = "2026-12-03T09:00:00.0000000+00:00",
            });

            var result = DashboardFindingPresenter.Present(tool, item, text);

            Assert.EndsWith("/Discord.exe", result.Title);
            Assert.DoesNotContain(@"AppData", result.Title);
            Assert.EndsWith(path, result.Detail);
        });

    [Fact]
    public void APackageKeepsItsNameAndFamilyAndGetsNoPath() =>
        WithCulture("en", text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["kind"] = "webcam",
                ["app"] = "Microsoft.WindowsCamera_8wekyb3d8bbwe",
                ["appName"] = "Camera",
                ["start"] = "2026-12-03T08:00:00.0000000+00:00",
            });

            var result = DashboardFindingPresenter.Present("camera-mic-history", item, text);

            Assert.EndsWith("/Camera (Microsoft.WindowsCamera_8wekyb3d8bbwe)", result.Title);
            Assert.DoesNotContain("—", result.Detail);
        });

    [Fact]
    public void CameraHistory_ShowsTheLength() =>
        WithCulture("es", text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["kind"] = "mic",
                ["app"] = "call.exe",
                ["start"] = "2026-12-03T08:00:00.0000000+00:00",
                ["end"] = "2026-12-03T09:02:03.0000000+00:00",
                ["durationSeconds"] = "3723",
            });

            Assert.EndsWith("(1:02:03)", DashboardFindingPresenter.Present("camera-mic-history", item, text).Detail);
        });

    [Theory]
    [InlineData("en", "Redirects a hostname")]
    [InlineData("fr", "Redirige un nom d’hôte")]
    [InlineData("es", "Redirige un nombre de host")]
    public void HostPresentation_LocalizesReason(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["hostname"] = "login.mybank.example",
                ["ip"] = "203.0.113.66",
                ["isSink"] = "False",
            });
            Assert.StartsWith(expected, DashboardFindingPresenter.Present("hosts", item, text).Detail);
        });
    }

    /// <summary>
    /// A row flagged beside a valid signature must say why in every presenter. The dashboard
    /// rebuilds lines from fields, and the reason - a chain valid only through a user-installed root -
    /// used to vanish, leaving "Signature valid" next to a [!] mark, or a bare path.
    /// </summary>
    [Theory]
    [InlineData("en", "valid ONLY through a user-installed root")]
    [InlineData("fr", "valide uniquement grâce à une racine installée")]
    [InlineData("es", "válida SOLO gracias a una raíz instalada")]
    public void AFlaggedValidSignatureSaysWhyInEveryPresenter(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var trust = new Dictionary<string, string?>
            {
                ["signature"] = "SignedTrusted",
                ["signer"] = "CN=Microsoft Windows",
                ["userInstalledTrust"] = "true",
            };
            var rows = new (string Tool, Dictionary<string, string?> Fields)[]
            {
                ("persistence", new(trust) { ["status"] = "SignatureValid", ["image"] = @"C:\x.dll", ["vector"] = "RunKey", ["name"] = "x" }),
                ("processes", new(trust) { ["name"] = "x.exe", ["pid"] = "7", ["path"] = @"C:\x.exe" }),
                ("modules", new(trust) { ["process"] = "app", ["pid"] = "7", ["module"] = "x.dll", ["path"] = @"C:\x.dll" }),
                ("connections", new(trust) { ["process"] = "x.exe", ["pid"] = "7", ["state"] = "ESTABLISHED" }),
                ("drivers", new(trust) { ["name"] = "x", ["concern"] = "Untrusted", ["image"] = @"C:\x.sys" }),
                ("input", new(trust) { ["name"] = "x", ["concern"] = "Untrusted", ["image"] = @"C:\x.sys" }),
            };

            foreach (var (tool, fields) in rows)
            {
                var detail = DashboardFindingPresenter.Present(tool, Item(Severity.Notable, fields), text).Detail;
                Assert.Contains(expected, detail, StringComparison.Ordinal);
            }
        });
    }

    [Theory]
    [InlineData("en", "third-party code loaded into a privileged process")]
    [InlineData("fr", "code tiers chargé dans un processus privilégié")]
    [InlineData("es", "código de terceros cargado en un proceso con privilegios")]
    public void ForeignCodeInAPrivilegedHostSaysSoBesideAValidSignature(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["status"] = "SignatureValid",
                ["image"] = @"C:\Program Files\Vendor\auth.dll",
                ["vector"] = "LsaPackage",
                ["name"] = "auth",
                ["privilegedHost"] = "LsaPackage",
            });

            var detail = DashboardFindingPresenter.Present("persistence", item, text).Detail;

            Assert.Contains(text["PersistenceStatusSignatureValid"], detail, StringComparison.Ordinal);
            Assert.Contains(expected, detail, StringComparison.Ordinal);
        });
    }

    /// <summary>
    /// The user-only fact had no field, so a flagged user-installed root fell back to the English
    /// report text; a user-only trusted publisher is new (WS-55).
    /// </summary>
    [Theory]
    [InlineData("en", "Root", "trusted for this user only: a root any program can install without elevation")]
    [InlineData("fr", "Root", "approuvée pour cet utilisateur seulement : une racine que tout programme peut installer sans élévation")]
    [InlineData("es", "TrustedPublisher", "editor de confianza solo para este usuario: cualquier programa puede añadir uno sin elevación")]
    [InlineData("fr", "TrustedPublisher", "éditeur approuvé pour cet utilisateur seulement : tout programme peut en ajouter un sans élévation")]
    public void AUserOnlyCertificateSaysSoInTheOperatorsLanguage(string culture, string role, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["role"] = role,
                ["userInstalled"] = "true",
                ["hasPrivateKey"] = "False",
                ["isSelfSigned"] = "True",
                ["signatureAlgorithm"] = "sha256RSA",
                ["keyBits"] = "4096",
                ["isRsa"] = "True",
            });

            Assert.Equal(expected, DashboardFindingPresenter.Present("certificates", item, text).Detail);
        });
    }

    [Theory]
    [InlineData("en", "replaces the machine's COM class with another program")]
    [InlineData("fr", "remplace la classe COM de la machine par un autre programme")]
    [InlineData("es", "sustituye la clase COM del equipo por otro programa")]
    public void AComClassOverrideSaysSoBesideAValidSignature(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["status"] = "SignatureValid",
                ["image"] = @"C:\Users\me\AppData\Roaming\helper.dll",
                ["vector"] = "ComHijack",
                ["name"] = "{11111111-1111-1111-1111-111111111111} [InprocServer32]",
                ["overridesMachineClass"] = "true",
            });

            var detail = DashboardFindingPresenter.Present("persistence", item, text).Detail;

            Assert.Contains(text["PersistenceStatusSignatureValid"], detail, StringComparison.Ordinal);
            Assert.Contains(expected, detail, StringComparison.Ordinal);
        });
    }

    /// <summary>
    /// The cache snapshot says nothing about where an answer came from, and every record used to
    /// read "resolved over the network".
    /// </summary>
    [Theory]
    [InlineData("en", "in the resolver cache")]
    [InlineData("fr", "dans le cache du résolveur")]
    [InlineData("es", "en la caché del resolvedor")]
    public void ACacheRecordIsNotClaimedToHaveComeFromTheNetwork(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["name"] = "example.invalid",
                ["type"] = "A",
                ["data"] = "203.0.113.7",
                ["ttl"] = "300",
            });

            var detail = DashboardFindingPresenter.Present("dns", item, text).Detail;

            Assert.Contains(expected, detail, StringComparison.Ordinal);
            Assert.DoesNotContain(text["DnsFromNetwork"], detail, StringComparison.Ordinal);
        });
    }

    /// <summary>
    /// A row about the hosts file itself is not a mapping. It used to fall into the redirect branch
    /// and read "redirects a hostname to an external address" - for an unreadable file, malformed
    /// records, or a relocated database.
    /// </summary>
    [Theory]
    [InlineData("en", "hostsUnreadable", "exists but access was denied")]
    [InlineData("fr", "hostsUnreadable", "l’accès a été refusé")]
    [InlineData("en", "acquisitionCoverage", "could not be interpreted")]
    [InlineData("es", "acquisitionCoverage", "no se pudieron interpretar")]
    [InlineData("en", "hostsLocation", "DataBasePath points Windows at")]
    [InlineData("fr", "hostsLocation", "DataBasePath dirige Windows vers")]
    [InlineData("en", "hostsLocationUnverified", "the standard location")]
    public void AHostsFileRowIsNeverPresentedAsARedirect(string culture, string kind, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["kind"] = kind,
                ["path"] = @"D:\relocated\hosts",
                ["standardPath"] = @"C:\Windows\System32\drivers\etc\hosts",
                ["malformedLines"] = "3",
            });

            var detail = DashboardFindingPresenter.Present("hosts", item, text).Detail;

            Assert.Contains(expected, detail, StringComparison.Ordinal);
            Assert.DoesNotContain(text["HostExternalRedirect"], detail, StringComparison.Ordinal);
        });
    }

    [Theory]
    [InlineData("en", "private network address")]
    [InlineData("fr", "adresse du réseau privé")]
    [InlineData("es", "dirección de red privada")]
    public void APrivateHostsRedirectIsNotPresentedAsExternal(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Notable, new()
            {
                ["hostname"] = "login.mybank.com",
                ["ip"] = "192.168.1.66",
                ["isSink"] = "False",
                ["isPrivate"] = "True",
            });

            var detail = DashboardFindingPresenter.Present("hosts", item, text).Detail;

            Assert.Contains(expected, detail, StringComparison.Ordinal);
            Assert.DoesNotContain(text["HostExternalRedirect"], detail, StringComparison.Ordinal);
        });
    }

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void AConnectionWithoutAStateDoesNotEndWithAnEmptyField(string culture)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["process"] = "thing",
                ["pid"] = "42",
                ["state"] = "",
            });

            Assert.Equal(
                text.Format("ProcessWithPid", "thing", "42"),
                DashboardFindingPresenter.Present("connections", item, text).Detail);
        });
    }

    [Theory]
    [InlineData("en", "Inbound/Block, Rule")]
    [InlineData("fr", "Entrant/Bloquer, Rule")]
    [InlineData("es", "Entrante/Bloquear, Rule")]
    public void FirewallPresentation_LocalizesEnumsAndPreservesRuleName(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var item = Item(Severity.Info, new()
            {
                ["direction"] = "Inbound",
                ["action"] = "Block",
                ["name"] = "Rule",
                ["program"] = @"C:\Program Files\App\app.exe",
            });

            var result = DashboardFindingPresenter.Present("firewall", item, text);

            Assert.Equal(expected, result.Title);
            Assert.Equal(@"C:\Program Files\App\app.exe", result.Detail);
        });
    }

    [Theory]
    [InlineData("en", "Firewall service unavailable", "Block")]
    [InlineData("fr", "Service de pare-feu indisponible", "Bloquer")]
    [InlineData("es", "Servicio de firewall no disponible", "Bloquear")]
    public void OutboundFirewallPresentation_LocalizesStatusAndAction(
        string culture,
        string expectedUnavailable,
        string expectedBlock)
    {
        WithCulture(culture, text =>
        {
            var status = Item(Severity.Info, new() { ["kind"] = "status", ["available"] = "False" });
            var statusResult = DashboardFindingPresenter.Present("outbound-firewall", status, text);
            Assert.StartsWith(expectedUnavailable, statusResult.Detail);

            var policy = Item(Severity.Info, new()
            {
                ["kind"] = "policy",
                ["path"] = @"C:\apps\a.exe",
                ["action"] = "Block",
            });
            var policyResult = DashboardFindingPresenter.Present("outbound-firewall", policy, text);
            Assert.Equal(@"C:\apps\a.exe", policyResult.Title);
            Assert.Equal(expectedBlock, policyResult.Detail);
        });
    }

    [Theory]
    [InlineData("en", "disabled")]
    [InlineData("fr", "désactiv")]
    [InlineData("es", "desactiv")]
    public void OutboundFirewallPresentation_DisabledPolicyIsExplicitAndLocalized(
        string culture,
        string expectedDisabledStem)
    {
        WithCulture(culture, text =>
        {
            var disabled = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Info, new()
                {
                    ["kind"] = "policy",
                    ["path"] = @"C:\apps\disabled.exe",
                    ["action"] = "Block",
                    ["enabled"] = "False",
                }),
                text);
            var enabled = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Info, new()
                {
                    ["kind"] = "policy",
                    ["path"] = @"C:\apps\disabled.exe",
                    ["action"] = "Block",
                    ["enabled"] = "True",
                }),
                text);

            Assert.NotEqual(enabled.Detail, disabled.Detail);
            Assert.Contains(expectedDisabledStem, disabled.Detail, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Theory]
    [InlineData("en", "filtering is degraded")]
    [InlineData("fr", "filtrage dégradé")]
    [InlineData("es", "filtrado degradado")]
    public void OutboundFirewallPresentation_DegradedRuntimeIsLocalizedAndNeverClaimedActive(
        string culture, string expectedDetail)
    {
        WithCulture(culture, text =>
        {
            var result = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Info, new()
                {
                    ["kind"] = "status",
                    ["available"] = "True",
                    ["mode"] = "Enforcement",
                    ["enforcement"] = "False",
                    ["effectiveState"] = "Degraded",
                }),
                text);

            Assert.Contains(expectedDetail, result.Detail, StringComparison.OrdinalIgnoreCase);
            foreach (var claim in (string[])["is active", "est actif", "filtrage actif", "está activo", "filtrado activo"])
            {
                Assert.DoesNotContain(claim, result.Detail, StringComparison.OrdinalIgnoreCase);
            }
        });
    }

    [Theory]
    [InlineData("en", "list is incomplete")]
    [InlineData("fr", "liste est incomplète")]
    [InlineData("es", "lista está incompleta")]
    public void OutboundFirewallPresentation_ObservationGapIsExplicit(
        string culture, string expectedDetail)
    {
        WithCulture(culture, text =>
        {
            var result = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Notable, new()
                {
                    ["kind"] = "status",
                    ["available"] = "True",
                    ["effectiveState"] = "AuditOnly",
                    ["unrecorded"] = "2",
                }),
                text);

            Assert.Contains(expectedDetail, result.Detail, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("2", result.Detail, StringComparison.Ordinal);
        });
    }

    [Theory]
    [InlineData("en", "filtering by application is active")]
    [InlineData("fr", "le filtrage par application est actif")]
    [InlineData("es", "el filtrado por aplicación está activo")]
    public void OutboundFirewallPresentation_OnlyObservedActiveRuntimeUsesTheLocalizedActiveMessage(
        string culture, string expectedDetail)
    {
        WithCulture(culture, text =>
        {
            var active = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Info, new()
                {
                    ["kind"] = "status",
                    ["available"] = "True",
                    ["mode"] = "Enforcement",
                    ["enforcement"] = "True",
                    ["effectiveState"] = "Active",
                }),
                text);
            var desiredOnly = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Info, new()
                {
                    ["kind"] = "status",
                    ["available"] = "True",
                    ["mode"] = "Enforcement",
                    ["enforcement"] = "False",
                    ["effectiveState"] = "AuditOnly",
                }),
                text);

            Assert.Contains(expectedDetail, active.Detail, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(expectedDetail, desiredOnly.Detail, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Theory]
    [InlineData("en", "not installed")]
    [InlineData("fr", "non installé")]
    [InlineData("es", "no instalado")]
    public void OutboundFirewallPresentation_UnavailablePipeDoesNotInventInstallationState(
        string culture, string forbiddenPhrase)
    {
        WithCulture(culture, text =>
        {
            var result = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Info, new() { ["kind"] = "status", ["available"] = "False" }),
                text);

            Assert.DoesNotContain(forbiddenPhrase, result.Detail, StringComparison.OrdinalIgnoreCase);
        });
    }

    // Regression, found on a real machine: a pending row has no "available" field, so an earlier
    // version fell through to the status branch and rendered every one of them as "the service is
    // not installed" while the service was running. The UI stated the opposite of the truth about
    // whether the machine was protected.
    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void OutboundFirewallPresentation_PendingRow_NeverSpeaksAsAStatusRow(string culture)
    {
        WithCulture(culture, text =>
        {
            var unavailable = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Info, new() { ["kind"] = "status", ["available"] = "False" }),
                text).Detail;

            var pending = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Notable, new()
                {
                    ["kind"] = "pending",
                    ["path"] = @"C:\jamaisvu\appinconnue.exe",
                    ["remote"] = "93.184.216.34:443",
                    ["observations"] = "3",
                }),
                text);

            Assert.Equal(@"C:\jamaisvu\appinconnue.exe", pending.Title);
            Assert.NotEqual(unavailable, pending.Detail);
            Assert.Contains("93.184.216.34:443", pending.Detail, StringComparison.Ordinal);
            Assert.Contains("3", pending.Detail, StringComparison.Ordinal);
        });
    }

    // A kind this presenter does not know must fall back to the report's own values. Speaking as a
    // status row is how the previous defect turned a new row type into a false claim.
    [Fact]
    public void OutboundFirewallPresentation_UnknownKind_FallsBackToTheReportsOwnValues()
    {
        WithCulture("en", text =>
        {
            var result = DashboardFindingPresenter.Present(
                "outbound-firewall",
                Item(Severity.Info, new() { ["kind"] = "something-new" }),
                text);

            Assert.Equal("raw-title", result.Title);
            Assert.Equal("raw-detail", result.Detail);
        });
    }

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void AntivirusPresentation_LocalizesEveryConcernFromIndexedEvidence(string culture)
    {
        WithCulture(culture, text =>
        {
            const string product = "Produit Ω;Vendor";
            var cases = new[]
            {
                (
                    Concern: "Protected",
                    Item: AntivirusItem("Protected", (product, "On", "UpToDate")),
                    Expected: text.Format("AntivirusProtected", product)),
                (
                    Concern: "SignaturesOutOfDate",
                    Item: AntivirusItem("SignaturesOutOfDate", (product, "On", "OutOfDate")),
                    Expected: text.Format("AntivirusSignaturesOutOfDate", product)),
                (
                    Concern: "SignatureStatusUnknown",
                    Item: AntivirusItem("SignatureStatusUnknown", (product, "On", "Unknown")),
                    Expected: text.Format("AntivirusSignatureStatusUnknown", product)),
                (
                    Concern: "ActivityStatusUnknown",
                    Item: AntivirusItem("ActivityStatusUnknown", (product, "Unknown", "OutOfDate")),
                    Expected: text.Format("AntivirusActivityStatusUnknown", product)),
                (
                    Concern: "NoActiveAntiVirus",
                    Item: AntivirusItem("NoActiveAntiVirus", (product, "Snoozed", "UpToDate")),
                    Expected: text.Format(
                        "AntivirusNoActive",
                        text.Format("AntivirusStateGroup", text["AntivirusStateSnoozed"], product))),
                (
                    Concern: "NoAntiVirusRegistered",
                    Item: AntivirusItem("NoAntiVirusRegistered"),
                    Expected: text["AntivirusNoneRegistered"]),
                (
                    Concern: "Unavailable",
                    Item: AntivirusItem("Unavailable"),
                    Expected: text["AntivirusUnavailable"]),
            };

            foreach (var sample in cases)
            {
                var result = DashboardFindingPresenter.Present("integrity", sample.Item, text);

                Assert.Equal(text["AntivirusProtectionTitle"], result.Title);
                Assert.Equal(sample.Expected, result.Detail);
                Assert.DoesNotContain("APPLICATION ENGLISH PROSE", result.Detail, StringComparison.Ordinal);
                if (sample.Item.Fields["registeredAntivirusCount"] != "0")
                {
                    Assert.Contains(product, result.Detail, StringComparison.Ordinal);
                }
            }
        });
    }

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void ControlledFolderAccessPresentation_LocalizesEveryNonDefenderConcern(string culture)
    {
        WithCulture(culture, text =>
        {
            var cases = new[]
            {
                (Concern: "Off", Expected: text["CfaOff"]),
                (Concern: "AuditOnly", Expected: text["CfaAuditOnly"]),
                (Concern: "BlockDiskModificationOnly", Expected: text["CfaBlockDiskModificationOnly"]),
                (Concern: "AuditDiskModificationOnly", Expected: text["CfaAuditDiskModificationOnly"]),
                (Concern: "Protecting", Expected: text["CfaProtecting"]),
                (Concern: "RuntimeRequirementsNotMet", Expected: text["CfaRuntimeRequirementsNotMet"]),
                (Concern: "Unavailable", Expected: text["CfaUnavailable"]),
            };

            foreach (var sample in cases)
            {
                var result = DashboardFindingPresenter.Present(
                    "integrity",
                    CfaItem(sample.Concern),
                    text);

                Assert.Equal(text["CfaTitle"], result.Title);
                Assert.Equal(sample.Expected, result.Detail);
                Assert.DoesNotContain("APPLICATION ENGLISH PROSE", result.Detail, StringComparison.Ordinal);
            }

            var unknown = DashboardFindingPresenter.Present(
                "integrity",
                CfaItem("UnknownMode", ("rawStateValue", "57")),
                text);
            Assert.Equal(text.Format("CfaUnknownMode", "57"), unknown.Detail);
            Assert.DoesNotContain("APPLICATION ENGLISH PROSE", unknown.Detail, StringComparison.Ordinal);
        });
    }

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void DefenderNotRunningPresentation_LocalizesEveryAntivirusEvidenceBranch(string culture)
    {
        WithCulture(culture, text =>
        {
            const string product = "Produit Ω;Vendor";
            var cases = new[]
            {
                (
                    Item: CfaItem(
                        "DefenderNotRunning",
                        ("antivirusConcern", "Protected"),
                        ("protectedThirdPartyAntivirus", product)),
                    Expected: text.Format("CfaDefenderNotRunningProtectedThirdParty", product)),
                (
                    Item: CfaItem("DefenderNotRunning", ("antivirusConcern", "Unavailable")),
                    Expected: text["CfaDefenderNotRunningAvUnavailable"]),
                (
                    Item: CfaItem(
                        "DefenderNotRunning",
                        ("antivirusConcern", "ActivityStatusUnknown"),
                        ("activityUnknownAntivirus", product)),
                    Expected: text.Format("CfaDefenderNotRunningActivityUnknown", product)),
                (
                    Item: CfaItem(
                        "DefenderNotRunning",
                        ("antivirusConcern", "SignatureStatusUnknown"),
                        ("onAntivirus", product)),
                    Expected: text.Format("CfaDefenderNotRunningSignatureUnknown", product)),
                (
                    Item: CfaItem(
                        "DefenderNotRunning",
                        ("antivirusConcern", "SignaturesOutOfDate"),
                        ("onAntivirus", product)),
                    Expected: text.Format("CfaDefenderNotRunningSignaturesOutOfDate", product)),
                (
                    Item: CfaItem("DefenderNotRunning", ("antivirusConcern", "Protected")),
                    Expected: text["CfaDefenderNotRunningInconsistent"]),
                (
                    Item: CfaItem("DefenderNotRunning", ("antivirusConcern", "NoActiveAntiVirus")),
                    Expected: text["CfaDefenderNotRunningNoOnAntivirus"]),
            };

            foreach (var sample in cases)
            {
                var result = DashboardFindingPresenter.Present("integrity", sample.Item, text);

                Assert.Equal(text["CfaTitle"], result.Title);
                Assert.Equal(sample.Expected, result.Detail);
                Assert.DoesNotContain("APPLICATION ENGLISH PROSE", result.Detail, StringComparison.Ordinal);
                if (sample.Expected.Contains(product, StringComparison.Ordinal))
                {
                    Assert.Contains(product, result.Detail, StringComparison.Ordinal);
                }
            }
        });
    }

    [Fact]
    public void AntivirusAndCfaResourceKeys_HaveExactEnglishFrenchSpanishParity()
    {
        var resources = new ResourceManager(
            "WinSight.Dashboard.Localization.Strings",
            typeof(LocalizationManager).Assembly);
        var sets = new[]
        {
            resources.GetResourceSet(CultureInfo.InvariantCulture, true, false),
            resources.GetResourceSet(CultureInfo.GetCultureInfo("fr"), true, false),
            resources.GetResourceSet(CultureInfo.GetCultureInfo("es"), true, false),
        };
        Assert.All(sets, Assert.NotNull);

        var relevantKeys = sets
            .Select(set => set!.Cast<DictionaryEntry>()
                .Select(entry => Assert.IsType<string>(entry.Key))
                .Where(key =>
                    key.StartsWith("Antivirus", StringComparison.Ordinal)
                    || key.StartsWith("Cfa", StringComparison.Ordinal))
                .ToHashSet(StringComparer.Ordinal))
            .ToArray();

        Assert.NotEmpty(relevantKeys[0]);
        Assert.True(relevantKeys[0].SetEquals(relevantKeys[1]));
        Assert.True(relevantKeys[0].SetEquals(relevantKeys[2]));
        foreach (var key in relevantKeys[0].Where(key => key != "AntivirusStateGroup"))
        {
            var english = sets[0]!.GetString(key);
            Assert.NotEqual(english, sets[1]!.GetString(key));
            Assert.NotEqual(english, sets[2]!.GetString(key));
        }
    }

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void EveryStructuredTool_HasAResourceBackedPresentation(string culture)
    {
        WithCulture(culture, text =>
        {
            var samples = new Dictionary<string, ReportItem>
            {
                ["processes"] = Item(Severity.Info, new() { ["name"] = "app", ["pid"] = "7" }),
                ["modules"] = Item(Severity.Notable, new() { ["process"] = "app", ["pid"] = "7", ["module"] = "x.dll" }),
                ["certificates"] = Item(Severity.Notable, new() { ["hasPrivateKey"] = "True" }),
                ["extensions"] = Item(Severity.Info, new()),
                ["connections"] = Item(Severity.Info, new() { ["process"] = "app", ["pid"] = "7", ["state"] = "ESTABLISHED" }),
                ["outbound-firewall"] = Item(Severity.Info, new() { ["kind"] = "status", ["available"] = "False" }),
            };

            foreach (var sample in samples)
            {
                var result = DashboardFindingPresenter.Present(sample.Key, sample.Value, text);
                Assert.False(string.IsNullOrWhiteSpace(result.Title));
                Assert.False(string.IsNullOrWhiteSpace(result.Detail));
                Assert.DoesNotContain("[UnknownValue]", result.Detail, StringComparison.Ordinal);
            }
        });
    }

    [Theory]
    [InlineData("en", "loaded from a folder")]
    [InlineData("fr", "chargée depuis un dossier")]
    [InlineData("es", "cargada desde una carpeta")]
    public void AnExtensionLoadedFromAFolderSaysSoInTheOperatorsLanguage(string culture, string expected)
    {
        WithCulture(culture, text =>
        {
            var unpacked = DashboardFindingPresenter.Present("extensions", Item(Severity.Notable, new()
            {
                ["permissions"] = "storage",
                ["location"] = "Unpacked",
            }), text);
            var installed = DashboardFindingPresenter.Present("extensions", Item(Severity.Info, new()
            {
                ["permissions"] = "storage",
                ["location"] = "Profile",
            }), text);

            Assert.StartsWith(expected, unpacked.Detail, StringComparison.Ordinal);
            Assert.EndsWith("storage", unpacked.Detail, StringComparison.Ordinal);
            Assert.Equal("storage", installed.Detail);
        });
    }

    [Theory]
    [InlineData("en", "Temporary", "False", "loaded for this session from about:debugging, without a signature; storage")]
    [InlineData("en", "Sideloaded", "False", "placed outside the profile by another program; storage")]
    [InlineData("en", "Profile", "True", "its signature is missing or broken; storage")]
    [InlineData("fr", "Temporary", "False", "chargée pour cette session depuis about:debugging, sans signature ; storage")]
    [InlineData("fr", "Sideloaded", "False", "déposée hors du profil par un autre programme ; storage")]
    [InlineData("fr", "Profile", "True", "sa signature manque ou est cassée ; storage")]
    [InlineData("es", "Temporary", "False", "cargada para esta sesión desde about:debugging, sin firma; storage")]
    [InlineData("es", "Sideloaded", "False", "colocada fuera del perfil por otro programa; storage")]
    [InlineData("es", "Profile", "True", "su firma falta o está rota; storage")]
    public void AFirefoxExtensionSaysWhereItCameFrom(string culture, string location, string unsigned, string expected) =>
        WithCulture(culture, text => Assert.Equal(
            expected,
            DashboardFindingPresenter.Present("extensions", Item(Severity.Notable, new()
            {
                ["permissions"] = "storage",
                ["location"] = location,
                ["unsigned"] = unsigned,
            }), text).Detail));

    [Theory]
    [InlineData("en", "Remote Desktop: on", "Network Level Authentication: not required; port: 13389  [the sign-in screen opens for anyone who reaches it, before they prove who they are]")]
    [InlineData("fr", "Bureau à distance : activé", "authentification au niveau du réseau : non exigée; port : 13389  [l'écran de connexion s'ouvre pour quiconque l'atteint, avant qu'il prouve qui il est]")]
    [InlineData("es", "Escritorio remoto: activado", "autenticación a nivel de red: no obligatoria; puerto: 13389  [la pantalla de inicio de sesión se abre para cualquiera que llegue, antes de que demuestre quién es]")]
    public void AWayInIsSaidInEveryLanguage(string culture, string title, string detail) =>
        WithCulture(culture, text =>
        {
            var shown = DashboardFindingPresenter.Present("remote", Item(Severity.Notable, new()
            {
                ["kind"] = "RemoteDesktop",
                ["state"] = "on",
                ["settings"] = "nla: not required; port: 13389",
                ["concern"] = "NoNetworkLevelAuthentication",
            }), text);
            Assert.Equal((title, detail), (shown.Title, shown.Detail));
        });

    [Theory]
    [InlineData("en", "Network Level Authentication: required; who may sign in: none")]
    [InlineData("fr", "authentification au niveau du réseau : exigée; qui peut se connecter : aucun")]
    [InlineData("es", "autenticación a nivel de red: obligatoria; quién puede iniciar sesión: ninguno")]
    public void WhoMaySignInIsSaidInEveryLanguage(string culture, string detail) =>
        WithCulture(culture, text =>
        {
            var shown = DashboardFindingPresenter.Present("remote", Item(Severity.Info, new()
            {
                ["kind"] = "RemoteDesktop",
                ["state"] = "off",
                ["settings"] = "nla: required",
                ["users"] = "none",
            }), text);
            Assert.Equal(detail, shown.Detail);
        });

    [Theory]
    [InlineData("en", "Windows Remote Management (WinRM): not checked", "startup: automatic; listeners: not readable without administrator rights")]
    [InlineData("fr", "Gestion à distance de Windows (WinRM) : non vérifié", "démarrage : automatique; écouteurs : illisibles sans droits d'administrateur")]
    [InlineData("es", "Administración remota de Windows (WinRM): no comprobado", "inicio: automático; escuchas: no legibles sin derechos de administrador")]
    public void AWayInThatCouldNotBeCheckedSaysSo(string culture, string title, string detail) =>
        WithCulture(culture, text =>
        {
            var shown = DashboardFindingPresenter.Present("remote", Item(Severity.Unverified, new()
            {
                ["kind"] = "RemoteManagement",
                ["state"] = "unknown",
                ["settings"] = "startup: automatic; listeners: not readable without administrator rights",
            }), text);
            Assert.Equal((title, detail), (shown.Title, shown.Detail));
        });

    /// <summary>Stopped now and set to start with Windows: "off" alone would reassure.</summary>
    [Theory]
    [InlineData("en", "OpenSSH server: off now, starts with Windows", "startup: automatic; service: stopped")]
    [InlineData("fr", "Serveur OpenSSH : arrêté, démarre avec Windows", "démarrage : automatique; service : arrêté")]
    [InlineData("es", "Servidor OpenSSH: detenido, se inicia con Windows", "inicio: automático; servicio: detenido")]
    public void AStoppedServiceThatStartsWithWindowsSaysSo(string culture, string title, string detail) =>
        WithCulture(culture, text =>
        {
            var shown = DashboardFindingPresenter.Present("remote", Item(Severity.Info, new()
            {
                ["kind"] = "SecureShell",
                ["state"] = "off",
                ["configured"] = "on",
                ["settings"] = "startup: automatic",
                ["service"] = "stopped",
            }), text);
            Assert.Equal((title, detail), (shown.Title, shown.Detail));
        });

    [Theory]
    [InlineData("en", "paused", "service: paused")]
    [InlineData("fr", "paused", "service : en pause")]
    [InlineData("es", "paused", "servicio: en pausa")]
    [InlineData("en", "changing", "service: starting or stopping")]
    [InlineData("fr", "changing", "service : en cours de démarrage ou d'arrêt")]
    [InlineData("es", "changing", "servicio: iniciándose o deteniéndose")]
    public void AServiceBetweenTwoStatesIsSaidInEveryLanguage(string culture, string service, string detail) =>
        WithCulture(culture, text => Assert.Equal(detail, DashboardFindingPresenter.Present("remote", Item(Severity.Unverified, new()
        {
            ["kind"] = "SecureShell",
            ["state"] = "unknown",
            ["settings"] = string.Empty,
            ["service"] = service,
        }), text).Detail));

    [Theory]
    [InlineData("en", "Set to answer", "when its service is started", "starts with Windows")]
    [InlineData("fr", "Réglé pour répondre", "quand son service est démarré", "démarre avec Windows")]
    [InlineData("es", "Configurado para responder", "cuando se inicia su servicio", "se inicia con Windows")]
    public void AChangedSetupIsSaidInEveryLanguage(string culture, string field, string before, string after) =>
        WithCulture(culture, text =>
        {
            var shown = DashboardFindingPresenter.Present("changes", Item(Severity.Info, new()
            {
                ["change"] = "modified",
                ["tool"] = "remote",
                ["item"] = "OpenSSH server: off",
                ["kind"] = "SecureShell",
                ["state"] = "off",
                ["changedFields"] = "configured",
                ["previousConfigured"] = "onDemand",
                ["configured"] = "on",
            }), text);
            Assert.Contains(field, shown.Detail, StringComparison.Ordinal);
            Assert.Contains(before, shown.Detail, StringComparison.Ordinal);
            Assert.Contains(after, shown.Detail, StringComparison.Ordinal);
        });

    [Fact]
    public void AnUnknownRemoteSettingKeepsItsText() =>
        WithCulture("fr", text =>
        {
            var shown = DashboardFindingPresenter.Present("remote", Item(Severity.Info, new()
            {
                ["kind"] = "SecureShell",
                ["state"] = "off",
                ["settings"] = "future: thing; odd",
            }), text);
            Assert.Equal(("Serveur OpenSSH : désactivé", "future : thing; odd"), (shown.Title, shown.Detail));
        });

    private static ReportItem Item(Severity severity, Dictionary<string, string?> fields) =>
        new(severity, "raw-title", "raw-detail", fields);

    private static ReportItem AntivirusItem(
        string concern,
        params (string Name, string Activity, string Signature)[] products)
    {
        var fields = new Dictionary<string, string?>
        {
            ["protection"] = "Antivirus",
            ["concern"] = concern,
            ["registeredAntivirusCount"] = products.Length.ToString(CultureInfo.InvariantCulture),
        };
        for (var index = 0; index < products.Length; index++)
        {
            var prefix = $"antivirusProduct.{index}.";
            fields[$"{prefix}name"] = products[index].Name;
            fields[$"{prefix}activity"] = products[index].Activity;
            fields[$"{prefix}signature"] = products[index].Signature;
        }
        return new ReportItem(
            Severity.Notable,
            "APPLICATION ENGLISH PROSE TITLE",
            "APPLICATION ENGLISH PROSE DETAIL",
            fields);
    }

    private static ReportItem CfaItem(
        string concern,
        params (string Key, string? Value)[] additionalFields)
    {
        var fields = new Dictionary<string, string?>
        {
            ["protection"] = "Controlled Folder Access",
            ["concern"] = concern,
        };
        foreach (var (key, value) in additionalFields)
        {
            fields[key] = value;
        }
        return new ReportItem(
            Severity.Notable,
            "APPLICATION ENGLISH PROSE TITLE",
            "APPLICATION ENGLISH PROSE DETAIL",
            fields);
    }

    private static void WithCulture(string culture, Action<LocalizationManager> assertion)
    {
        var text = LocalizationManager.Instance;
        var original = text.CurrentCode;
        try
        {
            text.SetCulture(culture);
            assertion(text);
        }
        finally
        {
            text.SetCulture(original);
        }
    }
}

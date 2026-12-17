using System.IO;
using System.Windows;

using WinSight.Application;
using WinSight.Core;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>Every other window, in every language, at its smallest and its preferred size.</summary>
[Collection(DashboardUiCollection.Name)]
public sealed class DialogLayoutTests(DashboardUi ui)
{
    private const string LongPath =
        @"C:\Program Files\Contoso Collaboration Suite\Application\149.0.2815.3\Installer\contoso-updater-service.exe";

    private static readonly bool[] SmallestToo = [false, true];

    [Theory]
    [InlineData("en")]
    [InlineData("fr")]
    [InlineData("es")]
    public void EveryDialogIsReadableAndReachable(string language) => ui.Run(() =>
    {
        LocalizationManager.Instance.SetCulture(language);
        var root = Directory.CreateTempSubdirectory("winsight-dialogs-").FullName;
        var problems = new List<string>();
        try
        {
            foreach (var (name, open) in Dialogs(root))
            {
                foreach (var smallest in SmallestToo)
                {
                    var window = open();
                    window.WindowStartupLocation = WindowStartupLocation.Manual;
                    (window.Left, window.Top, window.ShowActivated) = (-9000, 0, false);
                    if (smallest)
                    {
                        window.Width = window.MinWidth;
                        if (window.SizeToContent == SizeToContent.Manual)
                        {
                            window.Height = window.MinHeight;
                        }
                    }
                    window.Show();
                    DashboardUi.Settle();
                    var picture = $"{name}-{language}-{(smallest ? "small" : "normal")}";
                    problems.AddRange(LayoutAudit.Problems(window).Select(problem => $"{picture}: {problem}"));
                    LayoutAudit.Picture(window, picture);
                    if (window is RansomwareWindow ransomware)
                    {
                        ransomware.ForceClose();
                    }
                    else
                    {
                        window.Close();
                    }
                }
            }
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems.Distinct()));
    });

    internal static IEnumerable<(string Name, Func<Window> Open)> Dialogs(string root)
    {
        yield return ("settings", () => new SettingsWindow(new VirusTotalSettingsStore(Path.Combine(root, "key.bin"))));
        yield return ("guardian", () => Guardian(root));
        yield return ("camera", () => new CaptureWindowTests.State(root).Open(@"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        yield return ("ransomware", () => Ransomware(root));
        yield return ("ransomware-unknown", () => new RansomwareWindowTests.State(root).Open());
        yield return ("firewall-question", () => FirewallQuestion());
        yield return ("firewall-ask", () => new FirewallAskWindow(new FirewallServiceGateway(new FirewallPromptWindowTests.Client())));
        yield return ("signature", () => new SignatureWindow(
            LongPath, _ => SignatureWindowTests.Report(anchor: SignatureTrustAnchor.UserInstalledRoot) with { Path = LongPath, Sha256 = new string('A', 64) }));
        yield return ("signature-refused", () => new SignatureWindow(LongPath, _ => null));
    }

    private static AlertWindow Guardian(string root)
    {
        var entry = AlertWindowTests.RunEntry() with { Command = LongPath, Location = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run [Registry64]" };
        var window = new AlertWindow(entry, new AlertWindowTests.TestState(root).Presenter(new AlertWindowTests.FakeMutator()));
        window.SetPendingDecisions(12);
        window.StatusPanel.Visibility = Visibility.Visible;
        window.StatusText.Text = LocalizationManager.Instance.Format("AlertBlocked", Guid.Empty);
        return window;
    }

    private static RansomwareWindow Ransomware(string root)
    {
        var window = new RansomwareWindowTests.State(root).Open(RansomwareWindowTests.Suspect(1), RansomwareWindowTests.Suspect(2));
        window.SuspectsList.SelectedIndex = 0;
        return window;
    }

    private static FirewallPromptWindow FirewallQuestion()
    {
        var window = new FirewallPromptWindow(
            FirewallPromptWindowTests.Prompt with { ExecutablePath = LongPath },
            _ => Task.FromResult(FirewallMutationResult.Applied));
        window.StatusPanel.Visibility = Visibility.Visible;
        window.StatusText.Text = LocalizationManager.Instance["FirewallPromptNotApproved"];
        return window;
    }
}

using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;

using WinSight.Application;
using WinSight.Ransomware;
using WinSight.Reporting;
using WinSight.Response;

namespace WinSight.Dashboard;

/// <summary>One program of the list, as shown.</summary>
public sealed record SuspectView(string Label, string Path, RansomwareSuspect Suspect)
{
    /// <summary>What a screen reader announces for the row.</summary>
    public override string ToString() => $"{Label}. {Path}";
}

/// <summary>
/// The decision surface for a ransomware detection: suspend the program, then resume it or end it.
/// </summary>
/// <remarks>
/// Thin on purpose: <see cref="RansomwareIncident"/> decides and acts. Nothing is selected unless the
/// evidence points at one program only, and closing while a program is frozen says so first.
/// </remarks>
public partial class RansomwareWindow : Window
{
    private readonly RansomwareIncident _incident;
    private readonly Func<string, bool> _confirm;
    private bool _warnedAboutSuspended;
    private bool _forced;
    private int _more;

    internal RansomwareWindow(
        RansomwareIncident incident, RansomwareSignalKind kind, string path, bool writesWereRecorded,
        Func<string, bool>? confirm = null)
    {
        _incident = incident ?? throw new ArgumentNullException(nameof(incident));
        _confirm = confirm ?? AskYesNo;
        InitializeComponent();

        HeadingText.Text = Text[RansomwarePresenter.AlertMessageKey(kind)];
        FolderText.Text = UntrustedDisplayText.Neutralize(Text.Format("RansomwareWindowFolder", path));
        var search = incident.Search;
        SuspectsPanel.Visibility = search.Suspects.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        SuspectsList.ItemsSource = search.Suspects.Select(View).ToList();
        SuspectsList.SelectedIndex = search.Obvious is null ? -1 : 0;
        HintText.Text = search switch
        {
            { Suspects.Count: > 0 } => Text["RansomwareSuspendHint"],
            { ExitedWriter: { } writer } => Text.Format("RansomwareWriterGone", UntrustedDisplayText.Neutralize(writer)),
            _ => Text[writesWereRecorded ? "RansomwareNoSuspectWatched" : "RansomwareNoSuspect"],
        };
        RefreshButtons();
    }

    private static LocalizationManager Text => LocalizationManager.Instance;

    internal IReadOnlyList<RansomwareSuspect> Suspended => _incident.Suspended;

    private RansomwareSuspect? Selected => (SuspectsList.SelectedItem as SuspectView)?.Suspect;

    /// <summary>Counts what the same wave touched since, instead of opening another window.</summary>
    internal void NoteAnotherDetection()
    {
        MoreText.Text = Text.Format("RansomwareMoreDetections", ++_more);
        MoreText.Visibility = Visibility.Visible;
    }

    /// <summary>Closes without the reminder, for an exit that already asked.</summary>
    internal void ForceClose()
    {
        _forced = true;
        Close();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (_forced || _warnedAboutSuspended || _incident.Suspended.Count == 0)
        {
            return;
        }
        _warnedAboutSuspended = true;
        e.Cancel = true;
        ShowStatus(Text.Format("RansomwareStillSuspended", Names(_incident.Suspended),
            string.Join(", ", _incident.Suspended.Select(s => $"winsight resume {s.Identity.Pid} --confirm"))));
    }

    internal static string Names(IEnumerable<RansomwareSuspect> suspects) =>
        string.Join(", ", suspects.Select(s => UntrustedDisplayText.Neutralize(s.Target)));

    /// <summary>The message for what really happened; anything unforeseen reads as "unchanged, refused".</summary>
    internal static string MessageKeyFor(ResponseResult result) => result switch
    {
        { Outcome: ResponseOutcome.Succeeded, Kind: ResponseActionKind.SuspendProcess } => "RansomwareSuspended",
        { Outcome: ResponseOutcome.Succeeded, Kind: ResponseActionKind.ResumeProcess } => "RansomwareResumed",
        { Outcome: ResponseOutcome.Succeeded, Kind: ResponseActionKind.TerminateProcess } => "RansomwareTerminated",
        { Outcome: ResponseOutcome.PartiallyApplied } => "RansomwareActionPartial",
        { Outcome: ResponseOutcome.TargetNotFound or ResponseOutcome.TargetChanged } => "RansomwareTargetGone",
        { Outcome: ResponseOutcome.TargetProtected } => "RansomwareTargetProtected",
        { Diagnostics.AuditIntent.Durable: false } => "RansomwareActionNotRecorded",
        _ => "RansomwareActionRefused",
    };

    private static SuspectView View(RansomwareSuspect suspect) => new(
        Text.Format("RansomwareSuspectItem", UntrustedDisplayText.Neutralize(suspect.Name), suspect.Identity.Pid,
            Text[$"RansomwareEvidence{suspect.Evidence}"]),
        UntrustedDisplayText.Neutralize(suspect.Identity.ImagePath),
        suspect);

    private void SuspectsList_SelectionChanged(object sender, SelectionChangedEventArgs e) => RefreshButtons();

    private void SuspendButton_Click(object sender, RoutedEventArgs e) => Act(_incident.Suspend);

    private void ResumeButton_Click(object sender, RoutedEventArgs e) => Act(_incident.Resume);

    private void TerminateButton_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is { } suspect
            && _confirm(Text.Format("RansomwareTerminateConfirm", UntrustedDisplayText.Neutralize(suspect.Target))))
        {
            Act(_incident.Terminate);
        }
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();

    private void Act(Func<RansomwareSuspect, ResponseResult> action)
    {
        if (Selected is not { } suspect)
        {
            return;
        }
        var name = UntrustedDisplayText.Neutralize(suspect.Target);
        try
        {
            ShowStatus(Text.Format(MessageKeyFor(action(suspect)), name));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                     or System.Security.SecurityException or InvalidOperationException)
        {
            ShowStatus(Text.Format("RansomwareActionPartial", name));
        }
        _warnedAboutSuspended = false;
        RefreshButtons();
    }

    private void RefreshButtons()
    {
        var frozen = _incident.IsSuspended(Selected);
        SuspendButton.IsEnabled = Selected is not null && !frozen;
        ResumeButton.IsEnabled = frozen;
        TerminateButton.IsEnabled = frozen;
        var offersActions = _incident.Search.Suspects.Count > 0;
        foreach (var button in new[] { SuspendButton, ResumeButton, TerminateButton })
        {
            button.Visibility = offersActions ? Visibility.Visible : Visibility.Collapsed;
        }
        CloseButton.Content = Text[offersActions && StatusPanel.Visibility != Visibility.Visible
            ? "RansomwareIgnore" : "RansomwareClose"];
    }

    private void ShowStatus(string message)
    {
        StatusText.Text = message;
        StatusPanel.Visibility = Visibility.Visible;
    }

    private bool AskYesNo(string question) => System.Windows.MessageBox.Show(
        this, question, Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
}

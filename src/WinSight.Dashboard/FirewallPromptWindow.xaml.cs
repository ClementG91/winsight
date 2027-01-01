using System.IO;
using System.Windows;

using WinSight.Application;
using WinSight.Firewall;
using WinSight.Reporting;

namespace WinSight.Dashboard;

/// <summary>One application the firewall just blocked because nobody has decided about it.</summary>
public partial class FirewallPromptWindow : Window
{
    private readonly Func<FirewallAnswer, Task<FirewallMutationResult>> _answer;
    private bool _answering;
    private bool _answered;

    internal FirewallPromptWindow(FirewallPrompt prompt, Func<FirewallAnswer, Task<FirewallMutationResult>> answer)
    {
        ArgumentNullException.ThrowIfNull(prompt);
        _answer = answer ?? throw new ArgumentNullException(nameof(answer));
        Ticket = prompt.Ticket;
        InitializeComponent();
        HeadingText.Text = Text.Format(
            "FirewallPromptHeading", UntrustedDisplayText.Neutralize(Path.GetFileName(prompt.ExecutablePath)));
        PathText.Text = UntrustedDisplayText.Neutralize(prompt.ExecutablePath);
        Update(prompt);
    }

    internal Guid Ticket { get; }

    internal int Attempts { get; private set; }

    private static LocalizationManager Text => LocalizationManager.Instance;

    /// <summary>Follows the service. Null means the question no longer exists, so the window goes.</summary>
    internal void Update(FirewallPrompt? prompt)
    {
        if (prompt is not null)
        {
            Attempts = prompt.Attempts;
            RemoteText.Text = Text.Format(
                "FirewallPromptRow", UntrustedDisplayText.Neutralize(prompt.Remote), prompt.Attempts);
        }
        else if (!_answering && !_answered)
        {
            Close();
        }
    }

    private void KeepButton_Click(object sender, RoutedEventArgs e) => Close();

    private async void AllowOnceButton_Click(object sender, RoutedEventArgs e) =>
        await AnswerAsync(FirewallAnswer.AllowUntilRestart);

    private async void AllowAlwaysButton_Click(object sender, RoutedEventArgs e) =>
        await AnswerAsync(FirewallAnswer.AllowAlways);

    private async void BlockOnceButton_Click(object sender, RoutedEventArgs e) =>
        await AnswerAsync(FirewallAnswer.BlockUntilRestart);

    private async void BlockAlwaysButton_Click(object sender, RoutedEventArgs e) =>
        await AnswerAsync(FirewallAnswer.BlockAlways);

    internal async Task AnswerAsync(FirewallAnswer answer)
    {
        if (_answering)
        {
            return;
        }
        _answering = true;
        AnswerButtons.IsEnabled = false;
        var result = FirewallMutationResult.Rejected;
        try
        {
            result = await _answer(answer);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                     or TimeoutException or InvalidOperationException)
        {
            result = FirewallMutationResult.ServiceUnavailable;
        }
        _answering = false;
        _answered = result == FirewallMutationResult.Applied;
        // A refusal at the Windows prompt leaves the question open: another answer is still possible.
        AnswerButtons.IsEnabled = !_answered;
        StatusText.Text = Text[FirewallControlPresenter.AnswerMessageKey(result, answer)];
        StatusPanel.Visibility = Visibility.Visible;
        if (_answered)
        {
            KeepButton.Content = Text["FirewallPromptClose"];
        }
    }
}

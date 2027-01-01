using System.ComponentModel;
using System.Diagnostics;
using System.IO;

using WinSight.Application;
using WinSight.Attribution;
using WinSight.Firewall;

namespace WinSight.Dashboard;

/// <summary>
/// Firewall changes that outlive the service need an administrator. Instead of running the whole
/// dashboard elevated, Windows asks for approval and a second, short-lived copy makes that one change.
/// </summary>
/// <remarks>
/// The command line names a ticket, never a program: the service applies the answer to the program it
/// blocked itself, so a forged command line cannot allow something else.
/// </remarks>
internal static class FirewallElevation
{
    internal const string AnswerArgument = "--firewall-answer";
    internal const string AskOnArgument = "--firewall-ask-on";
    internal const string AskOffArgument = "--firewall-ask-off";
    private const int CancelledByUser = 1223;
    private const int FirstExitCode = 100;

    internal static bool IsRequest(IReadOnlyList<string> arguments) =>
        arguments is [AnswerArgument or AskOnArgument or AskOffArgument, ..];

    /// <summary>The ticket and answer of a command line, or null when it is anything else.</summary>
    internal static (Guid Ticket, FirewallAnswer Answer)? ParseAnswer(IReadOnlyList<string> arguments)
    {
        if (arguments is not [AnswerArgument, var ticket, var answer, ..] || !Guid.TryParseExact(ticket, "D", out var id))
        {
            return null;
        }
        return answer switch
        {
            nameof(FirewallAnswer.AllowAlways) => (id, FirewallAnswer.AllowAlways),
            nameof(FirewallAnswer.BlockAlways) => (id, FirewallAnswer.BlockAlways),
            _ => null,
        };
    }

    /// <summary>Runs in the elevated copy. <paramref name="finish"/> ends the process.</summary>
    internal static async Task RunAsync(
        IReadOnlyList<string> arguments, FirewallServiceGateway gateway, Action<FirewallMutationResult> finish)
    {
        try
        {
            if (arguments[0] == AskOnArgument)
            {
                var window = new FirewallAskWindow(gateway);
                window.Closed += (_, _) => finish(window.Result);
                window.Show();
                return;
            }
            finish(arguments[0] == AskOffArgument
                ? await gateway.DisableAskAsync()
                : ParseAnswer(arguments) is { } request
                    ? await gateway.AnswerAsync(request.Ticket, request.Answer)
                    : FirewallMutationResult.Rejected);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or System.Windows.Markup.XamlParseException)
        {
            finish(FirewallMutationResult.Rejected);
        }
    }

    internal static Task<FirewallMutationResult> AnswerAsync(
        FirewallServiceGateway gateway, Guid ticket, FirewallAnswer answer) =>
        answer is FirewallAnswer.AllowUntilRestart or FirewallAnswer.BlockUntilRestart || AttributionHost.IsElevated()
            ? gateway.AnswerAsync(ticket, answer)
            : AskWindowsAsync(AnswerArgument, ticket.ToString("D"), answer.ToString());

    internal static Task<FirewallMutationResult> StopAskingAsync(FirewallServiceGateway gateway) =>
        AttributionHost.IsElevated() ? gateway.DisableAskAsync() : AskWindowsAsync(AskOffArgument);

    /// <summary>
    /// Off the UI thread: the Windows prompt can stay open for minutes, and a dashboard that stops
    /// asking the service for that long is taken for a missing one.
    /// </summary>
    internal static Task<FirewallMutationResult> AskWindowsAsync(params string[] arguments)
    {
        var start = StartInfo(arguments);
        return Task.Run(async () =>
        {
            try
            {
                using var process = Process.Start(start);
                if (process is null)
                {
                    return FirewallMutationResult.Rejected;
                }
                await process.WaitForExitAsync().ConfigureAwait(false);
                return FromExitCode(process.ExitCode);
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == CancelledByUser)
            {
                return FirewallMutationResult.Unauthorized;
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or FileNotFoundException)
            {
                return FirewallMutationResult.Rejected;
            }
        });
    }

    /// <summary>Never zero: a copy that just closed would otherwise read as a change that was made.</summary>
    internal static int ToExitCode(FirewallMutationResult result) => FirstExitCode + (int)result;

    /// <summary>Anything the copy did not say itself, a crash included, is not a success.</summary>
    internal static FirewallMutationResult FromExitCode(int code) =>
        Enum.IsDefined((FirewallMutationResult)(code - FirstExitCode))
            ? (FirewallMutationResult)(code - FirstExitCode)
            : FirewallMutationResult.Rejected;

    internal static ProcessStartInfo StartInfo(IReadOnlyList<string> arguments)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath ?? throw new InvalidOperationException("No process path."))
        {
            UseShellExecute = true,
            Verb = "runas",
        };
        foreach (var argument in arguments.Concat(["--language", LocalizationManager.Instance.CurrentCode]))
        {
            start.ArgumentList.Add(argument);
        }
        return start;
    }
}

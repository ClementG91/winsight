using System.IO;

using WinSight.Application;
using WinSight.Firewall;

namespace WinSight.Dashboard;

/// <summary>The firewall windows on screen, kept in step with the questions the service holds.</summary>
internal sealed class FirewallPromptWindows(
    Func<Guid, FirewallAnswer, Task<FirewallMutationResult>> answer, Action<FirewallPromptWindow> show)
{
    private readonly FirewallPromptGate _gate = new();
    private readonly List<FirewallPromptWindow> _open = [];

    internal IReadOnlyList<FirewallPromptWindow> Open => _open;

    /// <summary>
    /// Null means the service did not answer in time, which says nothing about its questions: they
    /// stay, or a window would vanish under the click that answers it.
    /// </summary>
    internal void Follow(FirewallAskView? view)
    {
        if (view is null)
        {
            return;
        }
        var prompts = view.Prompts;
        foreach (var window in _open.ToList())
        {
            // Answered from the page, by another dashboard, or forgotten by the service.
            window.Update(prompts.FirstOrDefault(prompt => prompt.Ticket == window.Ticket));
        }
        foreach (var prompt in _gate.TakeNext(prompts, DateTimeOffset.UtcNow))
        {
            try
            {
                var window = new FirewallPromptWindow(prompt, given => answer(prompt.Ticket, given));
                window.Closed += (_, _) =>
                {
                    _open.Remove(window);
                    _gate.Closed(window.Ticket, window.Attempts, DateTimeOffset.UtcNow);
                };
                _open.Add(window);
                show(window);
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException
                                         or System.Windows.Markup.XamlParseException)
            {
                // Still in the list of the outbound firewall page.
                _gate.Closed(prompt.Ticket, prompt.Attempts, DateTimeOffset.UtcNow);
            }
        }
    }

    internal void CloseAll()
    {
        foreach (var window in _open.ToList())
        {
            window.Close();
        }
    }
}

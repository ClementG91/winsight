using System.Windows;
using System.Windows.Controls;

using WinSight.Application;
using WinSight.Firewall;
using WinSight.Reporting;

using CheckBox = System.Windows.Controls.CheckBox;

namespace WinSight.Dashboard;

/// <summary>
/// Turns Ask on. Lists the applications already seen using the network, so the usual ones can be
/// allowed at once instead of being blocked one by one the next time they connect.
/// </summary>
public partial class FirewallAskWindow : Window
{
    private readonly FirewallServiceGateway _gateway;

    internal FirewallAskWindow(FirewallServiceGateway gateway)
    {
        _gateway = gateway ?? throw new ArgumentNullException(nameof(gateway));
        InitializeComponent();
        ListText.Text = Text["FirewallAskLoading"];
        AllCheck.IsEnabled = false;
        Loaded += async (_, _) => await LoadAsync();
    }

    /// <summary>Closing the window without confirming changes nothing.</summary>
    internal FirewallMutationResult Result { get; private set; } = FirewallMutationResult.Unauthorized;

    private static LocalizationManager Text => LocalizationManager.Instance;

    internal async Task LoadAsync()
    {
        var view = await _gateway.GetViewAsync();
        if (!view.ServiceAvailable)
        {
            ListText.Text = Text["FirewallActionUnavailable"];
            return;
        }
        Applications.Children.Clear();
        foreach (var app in view.Pending)
        {
            Applications.Children.Add(new CheckBox
            {
                Tag = app.ExecutablePath,
                Margin = new Thickness(0, 3, 0, 3),
                // A TextBlock: plain text content would turn an underscore into an access key.
                Content = new TextBlock
                {
                    Text = UntrustedDisplayText.Neutralize(app.ExecutablePath),
                    TextWrapping = TextWrapping.Wrap,
                },
            });
        }
        ListText.Text = Text[view.Pending.Count == 0 ? "FirewallAskNoneSeen" : "FirewallAskSeen"];
        AllCheck.IsEnabled = view.Pending.Count > 0;
        StartButton.IsEnabled = true;
    }

    /// <summary>Checked and Unchecked rather than Click: assistive tools tick the box without clicking it.</summary>
    private void AllCheck_Changed(object sender, RoutedEventArgs e)
    {
        foreach (var check in Applications.Children.OfType<CheckBox>())
        {
            check.IsChecked = AllCheck.IsChecked == true;
        }
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e) => Close();

    private async void StartButton_Click(object sender, RoutedEventArgs e) => await StartAsync();

    internal async Task StartAsync()
    {
        StartButton.IsEnabled = false;
        var result = await AllowThenAskAsync();
        if (result == FirewallMutationResult.Applied)
        {
            Result = result;
            Close();
            return;
        }
        StatusText.Text = Text[FirewallControlPresenter.ResultMessageKey(result)];
        StartButton.IsEnabled = true;
    }

    /// <summary>The allowed applications first, so none of them is blocked in between.</summary>
    private async Task<FirewallMutationResult> AllowThenAskAsync()
    {
        var chosen = Applications.Children.OfType<CheckBox>()
            .Where(check => check.IsChecked == true)
            .Select(check => (string)check.Tag)
            .ToArray();
        foreach (var path in chosen)
        {
            var result = await _gateway.SetPolicyAsync(new AppFirewallPolicy(path, OutboundAction.Allow));
            if (result != FirewallMutationResult.Applied)
            {
                return result;
            }
        }
        return await _gateway.EnableAskAsync();
    }
}

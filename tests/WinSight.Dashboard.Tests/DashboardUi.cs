using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Threading;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>The tests that show real windows, one at a time.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class DashboardUiCollection : ICollectionFixture<DashboardUi>
{
    public const string Name = "dashboard-ui";
}

/// <summary>
/// The one WPF application of this test run, on its own thread with a running dispatcher.
/// </summary>
/// <remarks>
/// WPF allows a single <see cref="System.Windows.Application"/> per process, so every test that needs
/// the product's styles shares this one instead of creating its own.
/// </remarks>
public sealed class DashboardUi : IDisposable
{
    private readonly Thread _thread;
    private readonly Dispatcher _dispatcher;

    public DashboardUi()
    {
        var ready = new TaskCompletionSource<Dispatcher>();
        _thread = new Thread(() =>
        {
            try
            {
                var app = new App { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                // WPF raises Startup from the dispatcher. Let it pass before InitializeComponent attaches
                // the product's handler, which would start the real monitors on this computer.
                Settle();
                app.InitializeComponent();
                Settle();
                Assert.Empty(app.Windows);
                ready.SetResult(Dispatcher.CurrentDispatcher);
            }
            catch (Exception ex)
            {
                ready.SetException(ex);
                return;
            }
            Dispatcher.Run();
        })
        { IsBackground = true };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();
        _dispatcher = ready.Task.GetAwaiter().GetResult();
    }

    /// <summary>Runs a body on the UI thread and restores the interface language afterwards.</summary>
    public void Run(Action body)
    {
        ExceptionDispatchInfo? failure = null;
        var run = _dispatcher.InvokeAsync(() =>
        {
            var language = LocalizationManager.Instance.CurrentCode;
            try
            {
                body();
            }
            catch (Exception ex)
            {
                failure = ExceptionDispatchInfo.Capture(ex);
            }
            finally
            {
                LocalizationManager.Instance.SetCulture(language);
            }
        });
        // A hang detector, not a performance bound: a loaded Arm64 runner needs tens of seconds.
        Assert.True(run.Task.Wait(TimeSpan.FromMinutes(4)), "The window test did not finish.");
        failure?.Throw();
    }

    /// <summary>Lets pending layout, binding and rendering work finish.</summary>
    public static void Settle() =>
        Dispatcher.CurrentDispatcher.Invoke(static () => { }, DispatcherPriority.ApplicationIdle);

    public void Dispose()
    {
        _dispatcher.InvokeShutdown();
        _thread.Join(TimeSpan.FromSeconds(30));
    }
}

using Xunit;

namespace WinSight.AvMonitor.Tests;

/// <summary>
/// The real Media Foundation monitor, started on one thread and disposed on another, as the dashboard does:
/// its watch thread starts the camera monitor and its UI thread disposes it on exit.
/// </summary>
/// <remarks>
/// v0.16.4 stopped the monitor from the UI (single-threaded apartment) thread, where the object made on the
/// multithreaded watch thread cannot be reached: the stop threw <see cref="InvalidCastException"/>
/// (E_NOINTERFACE), the dashboard's exit stopped there and its ETW session was left running. Where Media
/// Foundation cannot monitor (a Windows N edition, some servers) the monitor never starts and there is
/// nothing to stop, so these tests show nothing there.
/// </remarks>
public sealed class CameraSensorActivitySourceApartmentTests
{
    [Theory]
    [InlineData(ApartmentState.MTA, ApartmentState.STA)] // the dashboard: watch thread, then UI thread
    [InlineData(ApartmentState.STA, ApartmentState.MTA)]
    [InlineData(ApartmentState.STA, ApartmentState.STA)]
    [InlineData(ApartmentState.MTA, ApartmentState.MTA)]
    public void TheMonitorIsDisposedFromAnyThread(ApartmentState startOn, ApartmentState disposeOn)
    {
        var source = new CameraSensorActivitySource();
        try
        {
            _ = OnThread(startOn, source.Start);

            var failure = OnThread<Exception?>(disposeOn, () =>
            {
                try
                {
                    source.Dispose();
                    return null;
                }
                catch (Exception ex)
                {
                    return ex;
                }
            });

            Assert.Null(failure);
        }
        finally
        {
            source.Dispose();
        }
    }

    [Fact]
    public void AMonitorStartedOnAUiThreadIsReadFromAnother()
    {
        using var source = new CameraSensorActivitySource();

        var started = OnThread(ApartmentState.STA, source.Start);
        var read = OnThread(ApartmentState.MTA, source.Read);

        Assert.True(!started || !read.Failed);
    }

    private static T OnThread<T>(ApartmentState apartment, Func<T> work)
    {
        T result = default!;
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                result = work();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(apartment);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(30)), $"The work on the {apartment} thread did not return.");
        if (failure is not null)
        {
            throw new Xunit.Sdk.XunitException($"The work on the {apartment} thread threw: {failure}");
        }
        return result;
    }
}

using System.ComponentModel;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.EventLog;
using WinSight.Firewall;
using WinSight.FirewallService;
using WinSight.NetMonitor;

// WinSight outbound-firewall service host. It exposes authenticated status and policy IPC,
// mutates WFP only after an explicit privileged transition has persisted enforcement intent,
// and reapplies that intent through the guarded startup path. Desired mode and effective
// runtime state remain separate so persisted intent can never be presented as proof of filtering.
//
// Verbs:
//   run         host the service (how the SCM and console debugging start it) [default]
//   install     register the Windows service (Administrator required)
//   install-path-trust-check <path>  inspect a path as data without SCM/WFP or elevation
//   uninstall   remove the Windows service (Administrator required)
//   status      report whether the service is installed
//
// The service is opt-in: the per-user application setup never installs it.

var commandDispatch = new FirewallServiceCommandHost(
    new WindowsFirewallServiceInstallCapability(),
    new WindowsServicePathTrustInspector()).Execute(args, Console.Out, Console.Error);
if (commandDispatch.Handled)
{
    return commandDispatch.ExitCode;
}

return await (commandDispatch.Verb switch
{
    FirewallServiceVerb.Uninstall => Task.FromResult(Uninstall()),
    FirewallServiceVerb.Status => Task.FromResult(Status()),
    FirewallServiceVerb.WfpSelfTest => Task.FromResult(WfpProbe()),
    FirewallServiceVerb.WfpProvision => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.WfpDeprovision => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.WfpStatus => Task.FromResult(WfpStatusVerb()),
    FirewallServiceVerb.WfpFilterAdd => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.WfpFilterRemove => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.WfpBlockAdd => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.WfpBlockRemove => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.WfpBlockStatus => Task.FromResult(WfpBlockStatus(args)),
    FirewallServiceVerb.EnforceStatus => EnforceStatusAsync(),
    FirewallServiceVerb.EnforceEnable => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.EnforceDisable => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.BlockApp => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.AllowApp => Task.FromResult(DisabledLowLevelMutation()),
    FirewallServiceVerb.Unknown => Task.FromResult(Usage()),
    _ => RunHostAsync(),
}).ConfigureAwait(false);

static int DisabledLowLevelMutation()
{
    Console.Error.WriteLine("[FW_DIRECT_MUTATION_DISABLED]");
    return 1;
}

static int Uninstall()
{
    if (!FirewallServiceInstaller.IsElevated())
    {
        Console.Error.WriteLine(
            "Removing the WinSight firewall service requires an elevated (Administrator) console.");
        return 1;
    }

    try
    {
        FirewallServiceInstaller.Uninstall();
        Console.WriteLine($"Removed '{FirewallServiceInstaller.DisplayName}'.");
        return 0;
    }
    catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or TimeoutException)
    {
        Console.Error.WriteLine("[FW_UNINSTALL_FAILED]");
        return 1;
    }
}

static int Status()
{
    try
    {
        Console.WriteLine(FirewallServiceInstaller.IsInstalled()
            ? $"{FirewallServiceInstaller.DisplayName} is installed."
            : $"{FirewallServiceInstaller.DisplayName} is not installed.");
        return 0;
    }
    catch (Win32Exception)
    {
        Console.Error.WriteLine("[FW_SERVICE_STATUS_UNAVAILABLE]");
        return 1;
    }
}

static int WfpProbe()
{
    if (!FirewallServiceInstaller.IsElevated())
    {
        Console.Error.WriteLine("The WFP self-test requires an elevated (Administrator) console.");
        return 1;
    }

    var result = WfpSelfTest.Run();
    if (result.EngineOpened && result.ErrorCode == 0)
    {
        Console.WriteLine(
            $"WFP engine opened. Existing filters visible: {result.FilterCount}. Read-only: no filter, provider or sublayer was added or changed.");
        return 0;
    }

    Console.Error.WriteLine("[FW_WFP_READ_FAILED]");
    return 1;
}

static int WfpStatusVerb()
{
    if (!FirewallServiceInstaller.IsElevated())
    {
        Console.Error.WriteLine("Reading the WFP provider/sublayer status requires an elevated (Administrator) console.");
        return 1;
    }

    try
    {
        var (provider, sublayer, permit) = WfpProvisioning.Status();
        Console.WriteLine(
            $"WinSight WFP provider: {Present(provider)}, sublayer: {Present(sublayer)}, permit-filter: {Present(permit)}. Per-app blocks are queried with wfp-block-status <path>.");
        return 0;

        static string Present(bool value) => value ? "present" : "absent";
    }
    catch (Exception ex) when (ex is Win32Exception or InvalidDataException)
    {
        Console.Error.WriteLine("[FW_WFP_READ_FAILED]");
        return 1;
    }
}

static int WfpBlockStatus(string[] arguments)
{
    if (!FirewallServiceInstaller.IsElevated())
    {
        Console.Error.WriteLine("Reading a WFP block status requires an elevated (Administrator) console.");
        return 1;
    }
    if (arguments.Length < 2 || string.IsNullOrWhiteSpace(arguments[1]))
    {
        Console.Error.WriteLine("Usage: winsight-firewall-service wfp-block-status <full path to an executable>");
        return 2;
    }

    try
    {
        var blocked = WfpProvisioning.IsBlocked(arguments[1]);
        Console.WriteLine(blocked ? "[FW_APP_BLOCKED]" : "[FW_APP_NOT_BLOCKED]");
        return 0;
    }
    catch (Exception ex) when (ex is Win32Exception or InvalidDataException)
    {
        Console.Error.WriteLine("[FW_WFP_READ_FAILED]");
        return 1;
    }
}

static async Task<int> EnforceStatusAsync()
{
    if (!FirewallServiceInstaller.IsElevated())
    {
        Console.Error.WriteLine("Reading enforcement status requires an elevated (Administrator) console.");
        return 1;
    }

    try
    {
        // This was the one caller taking the synchronous bridge, and it was already inside an async
        // method: the WFP engine handle now closes in order instead of behind a blocked thread.
        await using var coordinator = CreateCoordinator();
        var mode = await coordinator.GetModeAsync().ConfigureAwait(false);
        Console.WriteLine($"Persisted desired enforcement mode: {mode}. Effective runtime state: unknown (query the authenticated running service).");
        return 0;
    }
    catch (PolicyStorageTrustException refusal)
    {
        // Two outputs, two audiences. The marker stays invariant because scripts parse it and
        // because that sink must never carry variable text. The rule that refused goes through
        // the structured log instead, which is leak-tested and, for a console run, prints here.
        StartupLog().StorageProvisioningRefused(refusal.Code);
        Console.Error.WriteLine("[FW_ENFORCEMENT_STATUS_UNAVAILABLE]");
        return 1;
    }
    catch (Exception ex) when (ex is Win32Exception or InvalidDataException or IOException or InvalidOperationException)
    {
        Console.Error.WriteLine("[FW_ENFORCEMENT_STATUS_UNAVAILABLE]");
        return 1;
    }
}

/// <summary>
/// Logging for the refusals that happen before the host is built. A service writes to the event
/// log, which is where an operator looks after an SCM failure; a human running the host directly
/// gets the console. AddWindowsService gives the built host the same event-log sink, so a refusal
/// and a running service report to the same place under the same source name.
/// </summary>
/// <summary>
/// A one-shot startup log for the console verbs. The factory owns the sink, so this leaks it
/// deliberately for the lifetime of a short-lived verb rather than threading it through; the
/// host path builds and disposes its own.
/// </summary>
static ServiceStartupLog StartupLog() =>
    new(CreateStartupLoggerFactory().CreateLogger("WinSight.FirewallService.Startup"));

static ILoggerFactory CreateStartupLoggerFactory() =>
    LoggerFactory.Create(logging =>
    {
        if (WindowsServiceHelpers.IsWindowsService())
        {
            logging.AddEventLog(new EventLogSettings
            {
                SourceName = FirewallServiceInstaller.ServiceName,
                LogName = "Application",
            });
        }
        else
        {
            logging.AddSimpleConsole(options => options.SingleLine = true);
        }
    });

static EnforcementCoordinator CreateCoordinator()
{
    FirewallServicePaths.ProvisionDefaultDirectory();
    var store = CreateTrustedStore();
    return new EnforcementCoordinator(
        store,
        static () => new WfpOutboundFirewallEngine(),
        new WindowsFirewallServiceStartModeController());
}

static FirewallPolicyStore CreateTrustedStore() => new(
    FirewallServicePaths.DefaultPolicyFile,
    allowEnforcement: true,
    storageTrustGuard: new FirewallStorageTrustGuard(
        new WindowsServicePathTrustInspector(),
        FirewallServicePaths.DefaultDirectory,
        FirewallServicePaths.DefaultPolicyFile));

static int Usage()
{
    Console.Error.WriteLine(
        "Usage: winsight-firewall-service [run|install|install-path-trust-check <path>|uninstall|status|wfp-selftest|wfp-status|wfp-block-status <path>|enforce-status]");
    Console.Error.WriteLine(
        "Direct mutation aliases (wfp-provision/deprovision/filter-add/filter-remove/block-add/block-remove, enforce-enable/disable, block-app, allow-app) are disabled; use the authenticated service IPC through the dashboard.");
    return 2;
}

static async Task<int> RunHostAsync()
{
    var builder = Host.CreateApplicationBuilder();

    builder.Services.AddWindowsService(options => options.ServiceName = FirewallServiceInstaller.ServiceName);

    // The gate below runs before the host exists, so it cannot use the host's logger, and a
    // service has no console: writing these refusals to stderr left the operator with SCM error
    // 1053 and an empty event log. This factory reaches the event log the same way the built
    // host would, and the console when a human ran the host directly.
    using var startupLoggerFactory = CreateStartupLoggerFactory();
    var startupLog = new ServiceStartupLog(startupLoggerFactory.CreateLogger("WinSight.FirewallService.Startup"));

    // Provisioning and verification are a mandatory trust boundary. Failure prevents
    // policy access and, crucially, construction of the native WFP backend.
    try
    {
        FirewallServicePaths.ProvisionDefaultDirectory();
    }
    catch (PolicyStorageTrustException refusal)
    {
        // Both sinks, because neither replaces the other: stderr carries the invariant code a
        // console run and its scripts parse, and the structured log carries the deciding rule to
        // the event log, which is all a service has. The exception itself reaches neither.
        startupLog.StorageProvisioningRefused(refusal.Code);
        Console.Error.WriteLine("[FW_STORAGE_PROVISIONING_FAILED]");
        return 1;
    }
    catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidOperationException)
    {
        startupLog.StorageProvisioningFailed();
        Console.Error.WriteLine("[FW_STORAGE_PROVISIONING_FAILED]");
        return 1;
    }

    // The service is the privileged gate. Startup reads the mode only after storage trust;
    // the authority constructs the native backend lazily after its own fresh trusted load.
    var store = CreateTrustedStore();
    var loaded = await store.LoadOrAuditAsync().ConfigureAwait(false);
    if (!loaded.StorageTrusted)
    {
        startupLog.StorageUntrusted();
        Console.Error.WriteLine("[FW_STORAGE_UNTRUSTED]");
        return 1;
    }
    if (loaded.RecoveredToAuditOnly)
    {
        // Invalid trusted content is not an AuditOnly decision. Dynamic WFP ownership guarantees
        // connectivity is restored when the previous service process exits; refusing startup and
        // emitting a stable event prevents lost enforcement intent from looking healthy.
        startupLog.PolicyContentInvalid();
        Console.Error.WriteLine("[FW_POLICY_CONTENT_INVALID]");
        return 1;
    }
    startupLog.HostReady(loaded.Configuration.Mode);

    builder.Services.AddSingleton(store);
    builder.Services.AddSingleton<IFirewallServiceStartModeController, WindowsFirewallServiceStartModeController>();
    builder.Services.AddSingleton(sp => new EnforcementCoordinator(
        sp.GetRequiredService<FirewallPolicyStore>(),
        static () => new WfpOutboundFirewallEngine(),
        sp.GetRequiredService<IFirewallServiceStartModeController>()));
    builder.Services.AddSingleton<IFirewallMutationAuthority>(sp =>
        sp.GetRequiredService<EnforcementCoordinator>());

    // Shared by the observer that fills it and the dispatcher that serves and prunes it.
    builder.Services.AddSingleton<PendingOutboundLog>();
    // Shared by the pipe, which lists and answers prompts, and by the loop that decides whether
    // asking is still safe.
    builder.Services.AddSingleton<AskMonitor>(static _ => new AskMonitor());
    builder.Services.AddSingleton<IOutboundConnectionWatcher, OutboundConnectionWatcher>();
    builder.Services.AddSingleton<FirewallDispatchLog>();

    builder.Services.AddSingleton(sp => new FirewallRequestDispatcher(
        sp.GetRequiredService<FirewallPolicyStore>(),
        sp.GetRequiredService<IFirewallMutationAuthority>(),
        sp.GetRequiredService<PendingOutboundLog>(),
        sp.GetRequiredService<FirewallDispatchLog>().Failure,
        sp.GetRequiredService<AskMonitor>()));
    builder.Services.AddSingleton(sp => new FirewallConnectionHandler(
        sp.GetRequiredService<FirewallRequestDispatcher>()));
    builder.Services.AddSingleton<IFirewallServiceListener>(sp => new NamedPipeFirewallServer(
        sp.GetRequiredService<FirewallConnectionHandler>()));

    // The pipe worker is registered FIRST, and the startup service waits on its readiness before
    // installing a single filter. Hosted services start in registration order, and with the old
    // order filters were applied before the listener had even tried to claim its name: an
    // unprivileged caller holding \\.\pipe\WinSightFirewall made that claim fail, the host
    // stopped, and BFE - the session being dynamic - destroyed everything just installed. The
    // squatter got a loop of "filters applied, then immediately removed", which is worse than never
    // arming because the machine spent each interval believing it was protected.
    builder.Services.AddFirewallServiceWorker();
    // Startup always reconciles native truth: Enforcement rebuilds and verifies the exact
    // enabled-block set, while AuditOnly removes every orphaned WinSight-owned object.
    builder.Services.AddHostedService(sp => new EnforcementStartupService(
        sp.GetRequiredService<EnforcementCoordinator>(),
        sp.GetRequiredService<ILogger<EnforcementStartupService>>(),
        sp.GetRequiredService<IFirewallServiceListener>() as IFirewallServiceReadiness));
    // Observation is reporting only and runs whatever the mode: telling the operator what reached
    // the network is worth as much in audit-only, where it is the only thing the tool can do.
    builder.Services.AddHostedService<OutboundObserverService>();
    builder.Services.AddHostedService<AskSupervisor>();

    // Disposed, and disposed asynchronously. RunAsync starts and stops the host but never disposes
    // it, so the singletons it owns were being left to process exit: EnforcementCoordinator holds a
    // WFP engine handle and implements IAsyncDisposable to close it in order, and relying on the
    // process dying to do that is not a teardown, it is a hope.
    //
    // The switch is not ceremony. `IHost` declares only IDisposable, while the host the builder
    // actually produces implements IAsyncDisposable — and the async path is required, not preferred:
    // a service provider refuses to dispose a singleton that implements only IAsyncDisposable from a
    // synchronous Dispose(), which is exactly what EnforcementCoordinator now is.
    var host = builder.Build();
    // Capture the exit signal while the provider is alive. The host owns that provider and
    // DisposeAsync tears it down; resolving the signal afterwards races normal service shutdown
    // and turns an otherwise successful SCM recovery into an unhandled ObjectDisposedException.
    var exitSignal = host.Services.GetRequiredService<FirewallServiceExitSignal>();
    try
    {
        await host.RunAsync().ConfigureAwait(false);
    }
    finally
    {
        switch (host)
        {
            case IAsyncDisposable asyncHost:
                await asyncHost.DisposeAsync().ConfigureAwait(false);
                break;
            default:
                host.Dispose();
                break;
        }
    }

    // Non-zero when the endpoint was lost, so the Service Control Manager runs the failure actions
    // the installer configured. Exiting 0 told it the stop was intentional and nothing ever
    // restarted a service whose pipe had been squatted or had faulted.
    return exitSignal.ExitCode;
}

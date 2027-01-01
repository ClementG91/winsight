using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Reflection;
using System.Threading;
using Microsoft.Win32;

namespace WinSight.AskFirewall
{
    /// <summary>
    /// M4: each Windows service first has to work without filters, otherwise its result says nothing.
    /// DNS is also tried without the Windows permits, where it has to fail.
    /// </summary>
    internal sealed class WindowsServices
    {
        internal const int Count = 4;
        private const string VirtualClock = @"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\VMICTimeProvider";
        private readonly Settings _settings;
        private readonly Func<IFirewall> _open;
        private readonly Func<bool, bool, bool, List<FilterPlan>> _plan;

        internal WindowsServices(Settings settings, Func<IFirewall> open, Func<bool, bool, bool, List<FilterPlan>> plan)
        {
            _settings = settings;
            _open = open;
            _plan = plan;
        }

        internal void Measure(Measurement result)
        {
            var checks = new Dictionary<string, Func<string>> { { "dns", Dns } };
            if (!_settings.Rehearsal)
            {
                // These change the machine (lease, clock source), so a rehearsal leaves them out.
                checks.Add("dhcp", Dhcp);
                checks.Add("time", Time);
                checks.Add("windowsUpdate", WindowsUpdate);
            }
            var missing = Count - checks.Count;
            var failed = 0;
            foreach (var check in checks)
            {
                var before = Attempt(check.Value);
                if (before != null)
                {
                    missing++;
                    result.details[check.Key] = "NOT_RUN, already failing without filters: " + before;
                    continue;
                }
                var during = AttemptArmed(check.Value, true);
                if (during == null) { result.passed++; } else { failed++; }
                result.details[check.Key] = during ?? "PASS";
            }
            var control = AttemptArmed(Dns, false);
            result.details["dnsWithoutTheWindowsPermits"] = control ?? "still works";
            result.status = failed > 0 || control == null ? "FAIL" : missing > 0 ? "NOT_RUN" : "PASS";
        }

        private string AttemptArmed(Func<string> check, bool permitWindows)
        {
            using (var firewall = _open())
            {
                firewall.Add(_plan(true, true, permitWindows));
                return Attempt(check);
            }
        }

        private static string Attempt(Func<string> check)
        {
            try { return check(); }
            catch (Exception error) { return error.GetType().Name + ": " + (error.InnerException ?? error).Message; }
        }

        private string Dns()
        {
            Tool("ipconfig.exe", "/flushdns", 30);
            using (var probe = new ProbeClient(_settings.Target))
            {
                var code = probe.Ask("resolve " + _settings.Host).Code;
                return code == 0 ? null : "resolution failed with " + code;
            }
        }

        private static string Dhcp()
        {
            var before = Leases();
            if (before.Count == 0) { return "no adapter uses DHCP"; }
            Thread.Sleep(1500); // A lease time has a resolution of one second.
            var code = Tool("ipconfig.exe", "/renew", 120).Key;
            if (code != 0) { return "renewal failed with exit code " + code; }
            var after = Leases();
            var renewed = before.Any(l => after.ContainsKey(l.Key) && string.CompareOrdinal(after[l.Key], l.Value) > 0);
            return renewed ? null : "no lease was renewed";
        }

        private static Dictionary<uint, string> Leases()
        {
            const string query = "SELECT Index, DHCPLeaseObtained FROM Win32_NetworkAdapterConfiguration"
                + " WHERE IPEnabled = TRUE AND DHCPEnabled = TRUE";
            using (var search = new ManagementObjectSearcher(query))
            {
                return search.Get().Cast<ManagementObject>()
                    .Where(a => a["DHCPLeaseObtained"] != null)
                    .ToDictionary(a => (uint)a["Index"], a => (string)a["DHCPLeaseObtained"]);
            }
        }

        // A Hyper-V guest normally takes its time from the host, which would prove nothing about the
        // network. That source is switched off for the check and put back afterwards.
        private static string Time()
        {
            using (var provider = Registry.LocalMachine.OpenSubKey(VirtualClock, true))
            {
                var previous = provider == null ? null : provider.GetValue("Enabled");
                try
                {
                    if (previous != null) { provider.SetValue("Enabled", 0, RegistryValueKind.DWord); }
                    RestartClock();
                    return WaitForNetworkTime();
                }
                finally
                {
                    if (previous != null) { provider.SetValue("Enabled", previous, RegistryValueKind.DWord); }
                    RestartClock();
                }
            }
        }

        private static void RestartClock()
        {
            Tool("net.exe", "stop w32time", 60);
            Tool("net.exe", "start w32time", 60);
        }

        private static string WaitForNetworkTime()
        {
            var clock = Stopwatch.StartNew();
            var source = "";
            while (clock.Elapsed.TotalSeconds < 90)
            {
                var resync = Tool("w32tm.exe", "/resync /rediscover", 60).Key;
                source = Tool("w32tm.exe", "/query /source", 30).Value.Trim();
                // A server name has dots and no space; the built-in clocks are translated phrases.
                if (resync == 0 && source.Contains(".") && !source.Contains(" ")) { return null; }
                Thread.Sleep(3000);
            }
            return "no network time source after 90 s (last source: " + source + ")";
        }

        private static string WindowsUpdate()
        {
            var outcome = "no answer after 10 minutes";
            var search = new Thread(delegate () { outcome = Attempt(SearchForUpdates); }) { IsBackground = true };
            search.Start();
            search.Join(TimeSpan.FromMinutes(10));
            return outcome;
        }

        private static string SearchForUpdates()
        {
            var session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session", true));
            var searcher = Invoke(session, "CreateUpdateSearcher", BindingFlags.InvokeMethod);
            Invoke(searcher, "Online", BindingFlags.SetProperty, true);
            Invoke(searcher, "ServerSelection", BindingFlags.SetProperty, 2); // Windows Update itself, not a local server.
            var found = Invoke(searcher, "Search", BindingFlags.InvokeMethod, "IsInstalled=0 and Type='Software'");
            var code = Convert.ToInt32(Invoke(found, "ResultCode", BindingFlags.GetProperty), CultureInfo.InvariantCulture);
            return code == 2 ? null : "search ended with result " + code;
        }

        private static object Invoke(object target, string name, BindingFlags kind, params object[] arguments)
        {
            return target.GetType().InvokeMember(name, kind, null, target, arguments, CultureInfo.InvariantCulture);
        }

        private static KeyValuePair<int, string> Tool(string name, string arguments, int seconds)
        {
            using (var process = Child.Start(Path.Combine(Environment.SystemDirectory, name), arguments))
            {
                var output = process.StandardOutput.ReadToEndAsync();
                if (!process.WaitForExit(seconds * 1000))
                {
                    process.Kill();
                    throw new TimeoutException(name + " " + arguments + " did not finish in " + seconds + " s.");
                }
                return new KeyValuePair<int, string>(process.ExitCode, output.Result);
            }
        }
    }
}

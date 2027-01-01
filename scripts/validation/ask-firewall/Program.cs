using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace WinSight.AskFirewall
{
    internal static class Machine
    {
        internal static bool IsHyperVGuest()
        {
            using (var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS"))
            {
                return bios != null
                    && (bios.GetValue("SystemManufacturer") as string) == "Microsoft Corporation"
                    && (bios.GetValue("SystemProductName") as string) == "Virtual Machine";
            }
        }
    }

    internal static class Program
    {
        // The privileges the firewall service declares, and no other.
        private static readonly string[] ServicePrivileges =
        {
            "SeChangeNotifyPrivilege", "SeImpersonatePrivilege", "SeSystemProfilePrivilege",
        };

        private static int Main(string[] arguments)
        {
            try
            {
                switch (arguments.FirstOrDefault())
                {
                    case "probe": return Probe.Run();
                    case "hold": return Hold(arguments.Contains("--rehearsal"));
                    case "selftest": return SelfTest();
                    case "measure": return Measure(new Settings { Target = arguments[1] }, arguments[2]);
                    case "rehearse":
                        return Measure(
                            new Settings { Target = arguments[1], Rehearsal = true, Rounds = 2, EventRounds = 2 }, arguments[2]);
                    default:
                        Console.Error.WriteLine("Use Measure-AskFirewall.ps1.");
                        return 64;
                }
            }
            catch (Exception error) { Console.Error.WriteLine(error); return 70; }
        }

        /// <summary>Arms the planned filters and waits to be killed.</summary>
        private static int Hold(bool rehearsal)
        {
            var settings = new Settings { Target = Process.GetCurrentProcess().MainModule.FileName, Rehearsal = rehearsal };
            if (!rehearsal) { ServiceToken.ActAs(ServicePrivileges); }
            var measurements = new Measurements(settings);
            using (var firewall = measurements.OpenFirewall())
            {
                firewall.Add(measurements.Plan(true, true, true));
                Console.Out.WriteLine("armed");
                Console.Out.Flush();
                Console.In.ReadLine(); // Ends when the parent dies, so the filters never outlive a measurement.
            }
            return 0;
        }

        private static int Measure(Settings settings, string output)
        {
            if (!settings.Rehearsal) { ServiceToken.ActAs(ServicePrivileges); }
            var privileges = ServiceToken.Privileges();
            var isSystem = WindowsIdentity.GetCurrent().IsSystem;
            if (!settings.Rehearsal && (!isSystem || !privileges.SequenceEqual(ServicePrivileges)))
            {
                throw new InvalidOperationException(
                    "Not the service's own rights: system=" + isSystem + ", " + string.Join(", ", privileges));
            }
            var started = DateTime.UtcNow;
            var results = new Measurements(settings).Run();
            var verdict = Verdict(results);
            var report = new Dictionary<string, object>
            {
                { "schemaVersion", 1 },
                { "rehearsal", settings.Rehearsal },
                { "verdict", verdict },
                { "startedUtc", started.ToString("o") },
                { "finishedUtc", DateTime.UtcNow.ToString("o") },
                { "system", isSystem },
                { "privileges", privileges },
                { "measurements", results },
            };
            File.WriteAllText(output, new JavaScriptSerializer().Serialize(report), new UTF8Encoding(false));
            return verdict == "PASS" ? 0 : verdict == "NOT_RUN" ? 2 : 1;
        }

        private static string Verdict(List<Measurement> results)
        {
            if (results.Any(r => r.status == "FAIL")) { return "FAIL"; }
            return results.All(r => r.status == "PASS" || r.status == "NOTED") ? "PASS" : "NOT_RUN";
        }

        /// <summary>Everything that can be checked without opening the filtering engine.</summary>
        private static int SelfTest()
        {
            WfpSession.AssertLayouts();
            var application = WfpSession.ApplicationId(Process.GetCurrentProcess().MainModule.FileName);
            Check(WfpSession.ApplicationName(application).EndsWith(".exe", StringComparison.Ordinal), "application id");
            Check(WfpSession.ApplicationName(WfpSession.KernelApplicationId()) == "system", "kernel id");

            var plan = AskPlan.Build(new[] { application }, true, true);
            var block = plan.Single(f => !f.Permit);
            Check(block.NoneOfFlags == (AskPlan.Loopback | AskPlan.Reauthorize), "both exemptions in one condition");
            Check(plan.Where(f => f.Permit).All(f => f.Weight > block.Weight), "permits outrank the default block");
            Check(AskPlan.Allow(application).Weight > block.Weight, "an allowed application outranks the default block");
            Check(AskPlan.Build(new byte[0][], false, true).Single().NoneOfFlags == AskPlan.Reauthorize, "loopback control");
            Check(AskPlan.Build(new byte[0][], true, false).Single(f => !f.Permit).NoneOfFlags == AskPlan.Loopback, "open connection control");
            var shipped = AskPlan.ShippedBlock(application);
            Check(!shipped.Permit && !shipped.Weight.HasValue && shipped.NoneOfFlags == 0 && shipped.AnyFlag == 0, "shipped shape");

            var synthetic = WfpSession.ReadSynthetic(TimeSpan.FromSeconds(1), 7, 20001);
            Check(synthetic != null && synthetic.FilterId == 7 && synthetic.RemotePort == 20001, "drop event fields");
            Check(synthetic.DeliveryMilliseconds >= 900 && synthetic.DeliveryMilliseconds < 3000, "delivery read from the time Windows gave the block");

            Check(Measurements.ReportedInTime(1031, 1.7), "Windows' one-second report delay passes");
            Check(!Measurements.ReportedInTime(1500, 1.7), "a report 1.5 s late fails");
            Check(!Measurements.ReportedInTime(1031, 250), "a refusal that is not immediate fails");
            Check(!Measurements.ReportedInTime(null, 1.7) && !Measurements.ReportedInTime(1031, null), "nothing measured fails");
            Check(Measurements.Percentile95(Enumerable.Range(1, 100).Select(i => (double)i).ToList()) == 95, "95th percentile");
            Check(Measurements.Percentile95(new List<double>()) == null, "empty percentile");
            Check(Verdict(new List<Measurement> { With("PASS"), With("NOTED") }) == "PASS", "passing verdict");
            Check(Verdict(new List<Measurement> { With("PASS"), With("NOT_RUN") }) == "NOT_RUN", "a missing measurement is never a pass");
            Check(Verdict(new List<Measurement> { With("NOT_RUN"), With("FAIL") }) == "FAIL", "failing verdict");

            if (!Machine.IsHyperVGuest())
            {
                var refused = false;
                try { new WfpSession().Dispose(); } catch (InvalidOperationException) { refused = true; }
                Check(refused, "refusal outside a Hyper-V guest");
            }
            // Safe anywhere: only this thread loses privileges, and only until the process ends.
            ServiceToken.ActAs(ServicePrivileges);
            var kept = ServiceToken.Privileges();
            Check(kept.All(p => ServicePrivileges.Contains(p)), "only the service's privileges are kept");
            Console.WriteLine("privileges kept: " + string.Join(", ", kept));
            Console.WriteLine("selftest PASS");
            return 0;
        }

        private static Measurement With(string status) { return new Measurement { status = status }; }

        private static void Check(bool condition, string name)
        {
            if (!condition) { throw new InvalidOperationException("Self-test failed: " + name); }
        }
    }
}

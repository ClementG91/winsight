using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace WinSight.AskFirewall
{
    internal sealed class Measurement
    {
        public string id;
        public string question;
        public string status;
        public int passed;
        public int required;
        public Dictionary<string, object> details = new Dictionary<string, object>();
    }

    /// <summary>A prerequisite is missing: the measurement was not made, which is never a pass.</summary>
    internal sealed class NotRunException : Exception
    {
        internal NotRunException(string reason) : base(reason) { }
    }

    internal sealed class Settings
    {
        internal int Rounds = 20;
        internal int EventRounds = 100;
        internal bool Rehearsal;
        internal string Target;
        internal string Host = "example.com";
    }

    internal sealed class Measurements
    {
        private const int MaximumRetries = 5;
        private const string Unroutable = "192.0.2.1"; // TEST-NET-1, reserved for documentation: never a real host.
        private readonly Settings _settings;
        private readonly byte[] _targetId;
        private readonly byte[][] _windows;
        private string _server;

        internal Measurements(Settings settings)
        {
            _settings = settings;
            _targetId = WfpSession.ApplicationId(settings.Target);
            _windows = new[]
            {
                WfpSession.ApplicationId(Environment.SystemDirectory + "\\svchost.exe"),
                WfpSession.KernelApplicationId(),
            };
        }

        internal List<Measurement> Run()
        {
            FindServer();
            var services = new WindowsServices(_settings, OpenFirewall, Plan);
            return new List<Measurement>
            {
                Guard("M1", "Is a blocked connection reported with the right application and filter?", _settings.EventRounds, BlockedConnectionsAreReported),
                Guard("M2", "Does an open connection survive the filters being added?", _settings.Rounds, OpenConnectionsSurvive),
                Guard("M3", "Is loopback traffic exempt?", _settings.Rounds * 2, LoopbackIsExempt),
                Guard("M4", "Do DNS, DHCP, time and Windows Update work with the planned permits?", WindowsServices.Count, services.Measure),
                Guard("M5", "Does a new attempt pass after the application is allowed?", _settings.Rounds, AllowTakesEffect),
                Guard("M6", "Does the network return when the process is killed?", _settings.Rounds, KillRestoresNetwork),
                Guard("M7", "Does the shape of the shipped application block cut an open connection?", 0, ShippedBlockOnOpenConnection),
            };
        }

        internal IFirewall OpenFirewall()
        {
            return _settings.Rehearsal ? (IFirewall)new NoFirewall() : new WfpSession();
        }

        internal List<FilterPlan> Plan(bool exemptLoopback, bool exemptOpen, bool permitWindows)
        {
            return AskPlan.Build(permitWindows ? _windows : new byte[0][], exemptLoopback, exemptOpen);
        }

        private static Measurement Guard(string id, string question, int required, Action<Measurement> body)
        {
            var measurement = new Measurement { id = id, question = question, required = required };
            try
            {
                body(measurement);
                if (measurement.status == null) { measurement.status = measurement.passed == required ? "PASS" : "FAIL"; }
            }
            catch (NotRunException reason)
            {
                measurement.status = "NOT_RUN";
                measurement.details["reason"] = reason.Message;
            }
            catch (Exception error)
            {
                measurement.status = "FAIL";
                measurement.details["error"] = error.ToString();
            }
            Console.WriteLine("{0} {1} {2}/{3}", id, measurement.status, measurement.passed, required);
            return measurement;
        }

        private void FindServer()
        {
            try
            {
                using (var probe = new ProbeClient(_settings.Target))
                {
                    _server = Dns.GetHostAddresses(_settings.Host)
                        .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                        .Select(a => a.ToString())
                        .FirstOrDefault(a => probe.Ask(Connect(a)).Code == 0);
                }
            }
            catch (SocketException) { _server = null; }
        }

        private static string Connect(string address) { return "connect " + address + " 80 5000"; }

        private void RequireServer()
        {
            if (_server == null) { throw new NotRunException("No Internet connection before any filter was added."); }
        }

        // M1
        private void BlockedConnectionsAreReported(Measurement result)
        {
            var seen = new Dictionary<ushort, DropEvent>();
            var latencies = new List<double>();
            var refusals = new List<double>();
            var deliveries = new List<double>();
            var refused = 0;
            using (var firewall = OpenFirewall())
            using (var probe = new ProbeClient(_settings.Target))
            {
                result.details["netEventCollection"] = firewall.CollectsNetEvents();
                firewall.Subscribe(delegate (DropEvent drop)
                {
                    // Other applications are blocked too and may use any port: keep only the target.
                    if (!IsTarget(drop)) { return; }
                    lock (seen)
                    {
                        if (!seen.ContainsKey(drop.RemotePort)) { seen[drop.RemotePort] = drop; }
                        Monitor.PulseAll(seen);
                    }
                });
                var plan = Plan(true, true, true);
                var ids = firewall.Add(plan);
                // Two ids per filter, IPv4 first.
                var expected = ids.Length == 0 ? 0 : ids[2 * plan.FindIndex(f => f.Name == AskPlan.DefaultBlockName)];
                for (var round = 0; round < _settings.EventRounds; round++)
                {
                    var port = (ushort)(20000 + round);
                    var answer = probe.Ask("connect " + Unroutable + " " + port + " 1000");
                    if (answer.Code == Probe.Blocked) { refused++; refusals.Add(Milliseconds(answer.End - answer.Start)); }
                    var drop = WaitFor(seen, port, _settings.Rehearsal ? 0 : 5000);
                    if (drop == null) { continue; }
                    latencies.Add(Milliseconds(drop.Timestamp - answer.Start));
                    deliveries.Add(drop.DeliveryMilliseconds);
                    if (answer.Code == Probe.Blocked && drop.FilterId == expected) { result.passed++; }
                }
                // Negative control: an allowed application must not be reported as blocked.
                firewall.Add(new[] { AskPlan.Allow(_targetId) });
                probe.Ask("connect " + Unroutable + " 21000 1000");
                var control = WaitFor(seen, 21000, 2000) != null;
                result.details["allowedApplicationReported"] = control;
                if (control) { result.status = "FAIL"; }
            }
            var p95 = Percentile95(latencies);
            result.details["refused"] = refused;
            result.details["p95Milliseconds"] = p95;
            result.details["maximumMilliseconds"] = Maximum(latencies);
            // Where the delay comes from: the refusal the application sees, or the report of it.
            result.details["minimumMilliseconds"] = latencies.Count == 0 ? (double?)null : latencies.Min();
            result.details["refusalP95Milliseconds"] = Percentile95(refusals);
            // Split of the delay: from the block, as Windows dated it, to the report of it.
            result.details["deliveryP95Milliseconds"] = Percentile95(deliveries);
            result.details["deliveryMinimumMilliseconds"] = deliveries.Count == 0 ? (double?)null : deliveries.Min();
            if (!ReportedInTime(p95, Percentile95(refusals))) { result.status = "FAIL"; }
        }

        /// <summary>
        /// The block itself must be immediate. Windows dates the drop at once but reports it about a second
        /// later (2026-12-18: delivery 997 ms minimum, refusal p95 1.7 ms), so the report gets 1.5 s.
        /// </summary>
        internal static bool ReportedInTime(double? reportP95, double? refusalP95)
        {
            return reportP95.HasValue && reportP95.Value < MaximumReportMilliseconds
                && refusalP95.HasValue && refusalP95.Value < MaximumRefusalMilliseconds;
        }

        private const double MaximumReportMilliseconds = 1500;
        private const double MaximumRefusalMilliseconds = 100;

        private bool IsTarget(DropEvent drop)
        {
            return WfpSession.ApplicationName(drop.ApplicationId) == WfpSession.ApplicationName(_targetId);
        }

        private static DropEvent WaitFor(Dictionary<ushort, DropEvent> seen, ushort port, int timeout)
        {
            var clock = Stopwatch.StartNew();
            lock (seen)
            {
                DropEvent drop;
                while (!seen.TryGetValue(port, out drop))
                {
                    var left = timeout - (int)clock.ElapsedMilliseconds;
                    if (left <= 0) { return null; }
                    Monitor.Wait(seen, left);
                }
                return drop;
            }
        }

        // M2
        private void OpenConnectionsSurvive(Measurement result)
        {
            RequireServer();
            int newBlocked, controlBlocked;
            result.passed = Survivors(Plan(true, true, true), out newBlocked);
            var without = Survivors(Plan(true, false, true), out controlBlocked);
            result.details["newConnectionsBlocked"] = newBlocked;
            result.details["survivedWithoutTheCondition"] = without;
            // Surviving only means something if the same filters did stop new connections.
            if (newBlocked != _settings.Rounds || controlBlocked != _settings.Rounds) { result.status = "FAIL"; }
        }

        // M7
        private void ShippedBlockOnOpenConnection(Measurement result)
        {
            RequireServer();
            int newBlocked;
            var survived = Survivors(new List<FilterPlan> { AskPlan.ShippedBlock(_targetId) }, out newBlocked);
            result.details["survived"] = survived;
            result.details["cut"] = _settings.Rounds - survived;
            result.details["newConnectionsBlocked"] = newBlocked;
            result.details["scope"] = "Same filter shape as the shipped service, not the shipped service itself.";
            result.status = newBlocked == _settings.Rounds ? "NOTED" : "FAIL";
        }

        private int Survivors(List<FilterPlan> plan, out int newBlocked)
        {
            var survived = 0;
            newBlocked = 0;
            for (var round = 0; round < _settings.Rounds; round++)
            {
                using (var firewall = OpenFirewall())
                using (var holder = new ProbeClient(_settings.Target))
                using (var newcomer = new ProbeClient(_settings.Target))
                {
                    if (holder.Ask("open " + _server + " 80 5000 " + _settings.Host).Code != 0)
                    {
                        throw new NotRunException("The test server stopped answering in round " + (round + 1) + ".");
                    }
                    firewall.Add(plan);
                    if (newcomer.Ask(Connect(_server)).Code == Probe.Blocked) { newBlocked++; }
                    if (holder.Ask("finish").Code == 0) { survived++; }
                }
            }
            return survived;
        }

        // M3
        private void LoopbackIsExempt(Measurement result)
        {
            var v4 = Echoes(IPAddress.Loopback, true, _settings.Rounds);
            var v6 = Echoes(IPAddress.IPv6Loopback, true, _settings.Rounds);
            result.passed = v4 + v6;
            result.details["ipv4"] = v4;
            result.details["ipv6"] = v6;
            // Negative control: without the exemption the same test has to fail.
            var control = Echoes(IPAddress.Loopback, false, 1) + Echoes(IPAddress.IPv6Loopback, false, 1);
            result.details["passedWithoutTheExemption"] = control;
            if (control != 0) { result.status = "FAIL"; }
        }

        private int Echoes(IPAddress address, bool exemptLoopback, int rounds)
        {
            var passed = 0;
            var listener = new TcpListener(address, 0);
            listener.Start();
            try
            {
                new Thread(delegate () { ServeEcho(listener); }) { IsBackground = true }.Start();
                var port = ((IPEndPoint)listener.LocalEndpoint).Port;
                using (var firewall = OpenFirewall())
                using (var probe = new ProbeClient(_settings.Target))
                {
                    firewall.Add(Plan(exemptLoopback, true, true));
                    for (var round = 0; round < rounds; round++)
                    {
                        if (probe.Ask("echo " + address + " " + port + " 2000").Code == 0) { passed++; }
                    }
                }
            }
            finally { listener.Stop(); }
            return passed;
        }

        private static void ServeEcho(TcpListener listener)
        {
            try
            {
                while (true)
                {
                    using (var client = listener.AcceptSocket())
                    {
                        var data = new byte[1];
                        client.ReceiveTimeout = 2000;
                        try { if (client.Receive(data) == 1) { client.Send(data); } }
                        catch (SocketException) { }
                    }
                }
            }
            // The listener was stopped: the measurement is over.
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        }

        // M5
        private void AllowTakesEffect(Measurement result)
        {
            RequireServer();
            var delays = new List<double>();
            var retries = 0;
            using (var firewall = OpenFirewall())
            using (var probe = new ProbeClient(_settings.Target))
            {
                firewall.Add(Plan(true, true, true));
                for (var round = 0; round < _settings.Rounds; round++)
                {
                    if (probe.Ask(Connect(_server)).Code != Probe.Blocked) { continue; }
                    var start = Stopwatch.GetTimestamp();
                    var ids = firewall.Add(new[] { AskPlan.Allow(_targetId) });
                    var answer = probe.Ask(Connect(_server));
                    firewall.Remove(ids);
                    // A timeout comes from the network, a filter answers "access denied": repeat the round.
                    if (answer.Code == Probe.TimedOut && retries < MaximumRetries) { retries++; round--; continue; }
                    if (answer.Code != 0) { continue; }
                    var delay = Milliseconds(answer.End - start);
                    delays.Add(delay);
                    if (delay < 1000) { result.passed++; }
                }
            }
            result.details["maximumMilliseconds"] = Maximum(delays);
            result.details["networkTimeoutsRetried"] = retries;
        }

        // M6
        private void KillRestoresNetwork(Measurement result)
        {
            RequireServer();
            var delays = new List<double>();
            var program = Process.GetCurrentProcess().MainModule.FileName;
            using (var probe = new ProbeClient(_settings.Target))
            {
                for (var round = 0; round < _settings.Rounds; round++)
                {
                    var holder = Child.Start(program, _settings.Rehearsal ? "hold --rehearsal" : "hold");
                    try
                    {
                        if (holder.StandardOutput.ReadLine() != "armed")
                        {
                            throw new InvalidOperationException("The holder process did not arm its filters.");
                        }
                        if (probe.Ask(Connect(_server)).Code != Probe.Blocked) { continue; }
                        var delay = KillAndReconnect(holder, probe);
                        if (!delay.HasValue) { continue; }
                        delays.Add(delay.Value);
                        if (delay.Value < 5000) { result.passed++; }
                    }
                    finally { Child.Stop(holder); }
                }
            }
            result.details["maximumMilliseconds"] = Maximum(delays);
        }

        private double? KillAndReconnect(Process holder, ProbeClient probe)
        {
            var start = Stopwatch.GetTimestamp();
            holder.Kill();
            while (Milliseconds(Stopwatch.GetTimestamp() - start) < 5000)
            {
                var answer = probe.Ask(Connect(_server));
                if (answer.Code == 0) { return Milliseconds(answer.End - start); }
                Thread.Sleep(50);
            }
            return null;
        }

        internal static double Milliseconds(long ticks) { return Math.Round(ticks * 1000.0 / Stopwatch.Frequency, 1); }

        private static double? Maximum(List<double> values) { return values.Count == 0 ? (double?)null : values.Max(); }

        internal static double? Percentile95(List<double> values)
        {
            if (values.Count == 0) { return null; }
            return values.OrderBy(v => v).ElementAt((int)Math.Ceiling(values.Count * 0.95) - 1);
        }
    }
}

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace WinSight.AskFirewall
{
    /// <summary>
    /// The application under test: a separate executable file, so that WFP sees its own application id.
    /// It obeys one command per line and answers "code start end", with machine-wide clock ticks.
    /// </summary>
    internal static class Probe
    {
        internal const int Blocked = (int)SocketError.AccessDenied;
        internal const int TimedOut = (int)SocketError.TimedOut;
        internal const int Cut = -2;
        private const int AnswerTimeout = 5000;

        internal static int Run()
        {
            Socket open = null;
            string line;
            while ((line = Console.In.ReadLine()) != null && line != "exit")
            {
                var part = line.Split(' ');
                var start = Stopwatch.GetTimestamp();
                var code = 0;
                try
                {
                    switch (part[0])
                    {
                        case "connect":
                            using (Connect(part[1], part[2], part[3])) { }
                            break;
                        case "echo":
                            using (var socket = Connect(part[1], part[2], part[3]))
                            {
                                socket.Send(new byte[] { 42 });
                                var reply = new byte[1];
                                if (socket.Receive(reply) != 1 || reply[0] != 42) { code = Cut; }
                            }
                            break;
                        case "open":
                            open = Connect(part[1], part[2], part[3]);
                            // Half a request: the server waits for the rest, so the connection stays open.
                            open.Send(Encoding.ASCII.GetBytes("HEAD / HTTP/1.1\r\nHost: " + part[4] + "\r\n"));
                            break;
                        case "finish":
                            code = Finish(open);
                            open.Dispose();
                            open = null;
                            break;
                        case "resolve":
                            if (Dns.GetHostAddresses(part[1]).Length == 0) { code = Cut; }
                            break;
                        default:
                            throw new InvalidOperationException("Unknown command: " + part[0]);
                    }
                }
                catch (SocketException error) { code = error.ErrorCode; }
                Console.Out.WriteLine(string.Format(
                    CultureInfo.InvariantCulture, "{0} {1} {2}", code, start, Stopwatch.GetTimestamp()));
                Console.Out.Flush();
            }
            return 0;
        }

        private static Socket Connect(string address, string port, string timeout)
        {
            var target = IPAddress.Parse(address);
            var socket = new Socket(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                var pending = socket.BeginConnect(target, int.Parse(port, CultureInfo.InvariantCulture), null, null);
                if (!pending.AsyncWaitHandle.WaitOne(int.Parse(timeout, CultureInfo.InvariantCulture)))
                {
                    throw new SocketException(TimedOut);
                }
                socket.EndConnect(pending);
                socket.SendTimeout = socket.ReceiveTimeout = AnswerTimeout;
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        private static int Finish(Socket socket)
        {
            try
            {
                socket.Send(Encoding.ASCII.GetBytes("Connection: close\r\n\r\n"));
                var reply = new byte[512];
                var count = socket.Receive(reply);
                return count >= 5 && Encoding.ASCII.GetString(reply, 0, 5) == "HTTP/" ? 0 : Cut;
            }
            catch (SocketException) { return Cut; }
        }
    }

    internal sealed class ProbeAnswer
    {
        internal int Code;
        internal long Start;
        internal long End;
    }

    /// <summary>Drives one probe process.</summary>
    internal sealed class ProbeClient : IDisposable
    {
        private readonly Process _process;

        internal ProbeClient(string executable) { _process = Child.Start(executable, "probe"); }

        internal ProbeAnswer Ask(string command)
        {
            _process.StandardInput.WriteLine(command);
            _process.StandardInput.Flush();
            var line = _process.StandardOutput.ReadLine();
            if (line == null) { throw new IOException("The probe stopped: " + command); }
            var part = line.Split(' ');
            return new ProbeAnswer
            {
                Code = int.Parse(part[0], CultureInfo.InvariantCulture),
                Start = long.Parse(part[1], CultureInfo.InvariantCulture),
                End = long.Parse(part[2], CultureInfo.InvariantCulture),
            };
        }

        public void Dispose() { Child.Stop(_process); }
    }

    internal static class Child
    {
        internal static Process Start(string executable, string arguments)
        {
            return Process.Start(new ProcessStartInfo(executable, arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
            });
        }

        internal static void Stop(Process process)
        {
            using (process)
            {
                if (process.HasExited) { return; }
                try { process.Kill(); } catch (InvalidOperationException) { return; }
                process.WaitForExit(10000);
            }
        }
    }
}

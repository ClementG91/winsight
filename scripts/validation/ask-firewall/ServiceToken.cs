using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace WinSight.AskFirewall
{
    /// <summary>
    /// Leaves this process the firewall service's privileges and no other. The service gets them from
    /// its registration; Task Scheduler refuses a privilege list for a task that runs as SYSTEM
    /// (measured: "unexpected node Privilege"), so the measurement removes the rest from its own token.
    /// A removed privilege cannot be enabled again, and the processes it starts inherit the token.
    /// </summary>
    internal static class ServiceToken
    {
        private const uint TokenAdjustPrivileges = 0x20;
        private const uint TokenQuery = 0x8;
        private const int TokenPrivilegesClass = 3;
        private const int SePrivilegeRemoved = 0x4;
        private const int NotAllAssigned = 1300;
        // TOKEN_PRIVILEGES: a 4-byte count, then LUID_AND_ATTRIBUTES entries of 12 bytes (LUID, attributes).
        private const int EntriesOffset = 4;
        private const int EntrySize = 12;

        internal static void KeepOnly(IEnumerable<string> keep)
        {
            var wanted = new HashSet<string>(keep, StringComparer.Ordinal);
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out token))
            {
                throw new Win32Exception();
            }
            try
            {
                int size;
                GetTokenInformation(token, TokenPrivilegesClass, IntPtr.Zero, 0, out size);
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    if (!GetTokenInformation(token, TokenPrivilegesClass, buffer, size, out size))
                    {
                        throw new Win32Exception();
                    }
                    // The entries to remove are packed at the front of the same buffer: entries kept
                    // are not passed at all, so their enabled state does not change.
                    var count = Marshal.ReadInt32(buffer);
                    var removed = 0;
                    for (var i = 0; i < count; i++)
                    {
                        var entry = IntPtr.Add(buffer, EntriesOffset + (i * EntrySize));
                        var luid = Marshal.ReadInt64(entry);
                        if (wanted.Contains(Name(luid)))
                        {
                            continue;
                        }
                        var target = IntPtr.Add(buffer, EntriesOffset + (removed * EntrySize));
                        Marshal.WriteInt64(target, luid);
                        Marshal.WriteInt32(target, 8, SePrivilegeRemoved);
                        removed++;
                    }
                    if (removed == 0)
                    {
                        return;
                    }
                    Marshal.WriteInt32(buffer, removed);
                    if (!AdjustTokenPrivileges(token, false, buffer, 0, IntPtr.Zero, IntPtr.Zero)
                        || Marshal.GetLastWin32Error() == NotAllAssigned)
                    {
                        throw new Win32Exception();
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            finally
            {
                CloseHandle(token);
            }
        }

        private static string Name(long luid)
        {
            var length = 64;
            var name = new StringBuilder(length);
            if (!LookupPrivilegeName(null, ref luid, name, ref length))
            {
                throw new Win32Exception();
            }
            return name.ToString();
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int informationClass, IntPtr information, int length, out int returned);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, IntPtr state, int length, IntPtr previous, IntPtr returned);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeName(string system, ref long luid, StringBuilder name, ref int length);
    }
}

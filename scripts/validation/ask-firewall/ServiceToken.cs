using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace WinSight.AskFirewall
{
    /// <summary>
    /// Gives the calling thread the firewall service's privileges and no other. The service gets them
    /// from its registration; Task Scheduler refuses a privilege list for a task that runs as SYSTEM
    /// (measured: "unexpected node Privilege"). Only the thread that drives the filtering engine is
    /// reduced: the Windows tools the measurement starts (w32tm, net, the probe) keep the task's rights,
    /// as they would beside the real service (gate 37 saw "access denied" from w32tm when they did not).
    /// </summary>
    internal static class ServiceToken
    {
        private const uint TokenDuplicate = 0x2;
        private const uint TokenImpersonate = 0x4;
        private const uint TokenQuery = 0x8;
        private const uint TokenAdjustPrivileges = 0x20;
        private const int SecurityImpersonation = 2;
        private const int TokenImpersonation = 2;
        private const int TokenPrivilegesClass = 3;
        private const int SePrivilegeRemoved = 0x4;
        private const int NotAllAssigned = 1300;
        private const int NoToken = 1008;
        // TOKEN_PRIVILEGES: a 4-byte count, then LUID_AND_ATTRIBUTES entries of 12 bytes (LUID, attributes).
        private const int EntriesOffset = 4;
        private const int EntrySize = 12;

        /// <summary>The calling thread acts as this process with only <paramref name="keep"/> left.</summary>
        internal static void ActAs(IEnumerable<string> keep)
        {
            IntPtr process;
            if (!OpenProcessToken(GetCurrentProcess(), TokenDuplicate | TokenQuery, out process))
            {
                throw new Win32Exception();
            }
            IntPtr copy;
            try
            {
                if (!DuplicateTokenEx(process, TokenImpersonate | TokenQuery | TokenAdjustPrivileges, IntPtr.Zero,
                        SecurityImpersonation, TokenImpersonation, out copy))
                {
                    throw new Win32Exception();
                }
            }
            finally
            {
                CloseHandle(process);
            }
            try
            {
                RemoveAllBut(copy, new HashSet<string>(keep, StringComparer.Ordinal));
                if (!SetThreadToken(IntPtr.Zero, copy))
                {
                    throw new Win32Exception();
                }
            }
            finally
            {
                CloseHandle(copy);
            }
        }

        /// <summary>The privileges the calling thread acts with, sorted by name.</summary>
        internal static string[] Privileges()
        {
            IntPtr token;
            if (!OpenThreadToken(GetCurrentThread(), TokenQuery, true, out token))
            {
                if (Marshal.GetLastWin32Error() != NoToken
                    || !OpenProcessToken(GetCurrentProcess(), TokenQuery, out token))
                {
                    throw new Win32Exception();
                }
            }
            try
            {
                return WithPrivileges(token, (buffer, count) => Enumerable.Range(0, count)
                    .Select(i => Name(Marshal.ReadInt64(buffer, EntriesOffset + (i * EntrySize))))
                    .OrderBy(n => n, StringComparer.Ordinal)
                    .ToArray());
            }
            finally
            {
                CloseHandle(token);
            }
        }

        private static void RemoveAllBut(IntPtr token, HashSet<string> wanted)
        {
            WithPrivileges(token, (buffer, count) =>
            {
                // The entries to remove are packed at the front of the same buffer: entries kept are
                // not passed at all, so their enabled state does not change.
                var removed = 0;
                for (var i = 0; i < count; i++)
                {
                    var luid = Marshal.ReadInt64(buffer, EntriesOffset + (i * EntrySize));
                    if (wanted.Contains(Name(luid)))
                    {
                        continue;
                    }
                    var target = EntriesOffset + (removed * EntrySize);
                    Marshal.WriteInt64(buffer, target, luid);
                    Marshal.WriteInt32(buffer, target + 8, SePrivilegeRemoved);
                    removed++;
                }
                if (removed == 0)
                {
                    return 0;
                }
                Marshal.WriteInt32(buffer, removed);
                if (!AdjustTokenPrivileges(token, false, buffer, 0, IntPtr.Zero, IntPtr.Zero)
                    || Marshal.GetLastWin32Error() == NotAllAssigned)
                {
                    throw new Win32Exception();
                }
                return removed;
            });
        }

        private static T WithPrivileges<T>(IntPtr token, Func<IntPtr, int, T> use)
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
                return use(buffer, Marshal.ReadInt32(buffer));
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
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

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentThread();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenThreadToken(IntPtr thread, uint access, bool openAsSelf, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr copy);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetThreadToken(IntPtr thread, IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int informationClass, IntPtr information, int length, out int returned);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, IntPtr state, int length, IntPtr previous, IntPtr returned);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeName(string system, ref long luid, StringBuilder name, ref int length);
    }
}

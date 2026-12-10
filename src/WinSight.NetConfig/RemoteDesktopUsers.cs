using System.Runtime.InteropServices;
using System.Security.Principal;

namespace WinSight.NetConfig;

/// <summary>One member of a local group, as the account database names it.</summary>
/// <param name="Name">Domain and name, such as <c>PC\zoe</c>; a well-known group has no domain.</param>
/// <param name="Sid">Its security identifier, such as <c>S-1-1-0</c>.</param>
public sealed record GroupMember(string Name, string Sid);

/// <summary>The members of a local group, or why they could not be read.</summary>
/// <param name="Members">The members; null when the read failed.</param>
/// <param name="Error">0 when read; otherwise the Windows error code.</param>
public sealed record GroupMembership(IReadOnlyList<GroupMember>? Members, int Error)
{
    public static GroupMembership Read(IReadOnlyList<GroupMember> members) => new(members, 0);

    public static GroupMembership Refused(int error) => new(null, error);
}

/// <summary>
/// Reads who is in the built-in Remote Desktop Users group: the accounts that may sign in through Remote
/// Desktop besides the administrators. One read-only call into the local account database
/// (<c>NetLocalGroupGetMembers</c>), which any signed-in account may make; nothing is changed.
/// </summary>
public static class RemoteDesktopUsers
{
    private const int Success = 0;
    private const int GroupNotFound = 2220; // NERR_GroupNotFound
    private const int MaxPreferredLength = -1;

    public static GroupMembership Read()
    {
        string group;
        try
        {
            // The group's name is translated with Windows ("Utilisateurs du Bureau à distance"): ask for
            // it by its well-known identifier, which never changes.
            var account = new SecurityIdentifier(WellKnownSidType.BuiltinRemoteDesktopUsersSid, null)
                .Translate(typeof(NTAccount)).Value;
            group = account[(account.LastIndexOf('\\') + 1)..];
        }
        catch (SystemException ex)
        {
            return GroupMembership.Refused(ex.HResult);
        }
        return ReadMembers(group);
    }

    private static GroupMembership ReadMembers(string group)
    {
        var status = NetLocalGroupGetMembers(
            null, group, 2, out var buffer, MaxPreferredLength, out var read, out _, IntPtr.Zero);
        try
        {
            if (status == GroupNotFound)
            {
                // No group, nobody in it: Windows editions without a Remote Desktop server.
                return GroupMembership.Read([]);
            }
            if (status != Success)
            {
                return GroupMembership.Refused(status);
            }
            var members = new List<GroupMember>(read);
            var size = Marshal.SizeOf<LocalGroupMembersInfo2>();
            for (var i = 0; i < read; i++)
            {
                var info = Marshal.PtrToStructure<LocalGroupMembersInfo2>(buffer + (i * size));
                var sid = new SecurityIdentifier(info.Sid).Value;
                members.Add(new GroupMember((info.DomainAndName ?? sid).TrimStart('\\'), sid));
            }
            return GroupMembership.Read(members);
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                _ = NetApiBufferFree(buffer);
            }
        }
    }

    /// <summary>LOCALGROUP_MEMBERS_INFO_2.</summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LocalGroupMembersInfo2
    {
        public IntPtr Sid;
        public int SidUsage;
        public string? DomainAndName;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NetLocalGroupGetMembers(
        string? serverName,
        string localGroupName,
        int level,
        out IntPtr buffer,
        int preferredMaximumLength,
        out int entriesRead,
        out int totalEntries,
        IntPtr resumeHandle);

    [DllImport("netapi32.dll", ExactSpelling = true)]
    private static extern int NetApiBufferFree(IntPtr buffer);
}

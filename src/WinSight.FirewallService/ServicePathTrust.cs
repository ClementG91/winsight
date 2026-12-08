using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

using WinSight.Core;

namespace WinSight.FirewallService;

public enum PathTrustCode
{
    Trusted, InvalidPath, OutsideProgramData, MissingComponent, ReparsePoint,
    UntrustedOwner, WritableByUnprivilegedPrincipal, IdentityChanged, InspectionFailed,

    /// <summary>
    /// The path is not on local storage: a UNC share, a device-namespace path, or a mapped network
    /// drive.
    /// </summary>
    /// <remarks>
    /// <b>Why this is its own refusal and not merely an invalid path.</b> The whole inspection asks
    /// Windows who owns each component and what its ACL grants. On a remote path those answers come
    /// from the server, and a server an attacker controls reports whatever ACL makes the check pass.
    /// The trust decision would then be the attacker's to make.
    ///
    /// Walking there is itself the second problem: the service runs as SYSTEM, and touching a UNC
    /// path makes it authenticate to that host as the machine account - a coercion primitive handed
    /// out for free by a check whose only purpose is caution.
    /// </remarks>
    NotOnLocalStorage,
}

[Flags]
public enum DangerousPathAccess
{
    None = 0, WriteData = 1, AppendData = 2, CreateFiles = 4, CreateDirectories = 8,
    Delete = 16, DeleteChildren = 32, ChangePermissions = 64, TakeOwnership = 128,
}

public static class ServicePathRights
{
    /// <summary>
    /// Translates a raw <see cref="FileSystemRights"/> mask into the dangerous-access flags that would
    /// let an unprivileged principal tamper with a trusted path component.
    /// </summary>
    /// <remarks>
    /// The composite rights <see cref="FileSystemRights.Modify"/> and <see cref="FileSystemRights.FullControl"/>
    /// MUST NOT be probed with a bitwise-AND-non-zero test: they include the Read/Execute/Synchronize
    /// bits, so such a probe reports a harmless Read&amp;Execute grant as writable. Only the atomic
    /// write/delete/ownership bits are inspected; because Modify and FullControl are supersets that
    /// contain those atomic bits, a genuine Modify/FullControl grant is still detected.
    ///
    /// Windows overloads the write (0x2) and append (0x4) bits by object type. On a file they are
    /// WriteData/AppendData — overwriting or growing the binary, both dangerous. On a directory they are
    /// CreateFiles/CreateDirectories. Planting a new file (CreateFiles) enables DLL side-loading, so it
    /// stays dangerous; but creating a new sub-directory (CreateDirectories) cannot modify, replace, or
    /// delete an existing protected child — that needs Delete/DeleteChildren, which remain flagged — so
    /// it is not dangerous. Without this distinction no path under C:\ could ever be trusted, because the
    /// default C:\ ACL lets authenticated users create sub-directories (how "mkdir C:\foo" works).
    /// </remarks>
    public static DangerousPathAccess Map(FileSystemRights rights, bool isDirectory)
    {
        // An ACE may express its grant with the generic bits, which Windows resolves through the
        // object's generic mapping at access-check time and .NET hands back unresolved. A component
        // granting Users GENERIC_ALL shares no bit with WriteData or Delete, so every test below
        // read None and the path was trusted - a path an unprivileged account fully controls,
        // accepted by the check whose entire job is to refuse exactly that.
        rights = GenericFileRights.Expand(rights);

        var result = DangerousPathAccess.None;
        // 0x2 — WriteData (file: overwrite) / CreateFiles (directory: plant → DLL side-load). Both dangerous.
        if ((rights & FileSystemRights.WriteData) != 0)
            result |= isDirectory ? DangerousPathAccess.CreateFiles : DangerousPathAccess.WriteData;
        // 0x4 — AppendData (file: grow the binary → dangerous) / CreateDirectories (directory: benign).
        if ((rights & FileSystemRights.AppendData) != 0 && !isDirectory)
            result |= DangerousPathAccess.AppendData;
        if ((rights & FileSystemRights.Delete) != 0) result |= DangerousPathAccess.Delete;
        if ((rights & FileSystemRights.DeleteSubdirectoriesAndFiles) != 0) result |= DangerousPathAccess.DeleteChildren;
        if ((rights & FileSystemRights.ChangePermissions) != 0) result |= DangerousPathAccess.ChangePermissions;
        if ((rights & FileSystemRights.TakeOwnership) != 0) result |= DangerousPathAccess.TakeOwnership;
        return result;
    }
}

public sealed record PathAccessMetadata(
    string PrincipalSid,
    bool IsAllow,
    bool IsInherited,
    DangerousPathAccess DangerousAccess);

public sealed record PathComponentMetadata(
    string CanonicalPath,
    bool Exists,
    bool IsDirectory,
    bool IsReparsePoint,
    string? OwnerSid,
    string StableIdentity,
    IReadOnlyList<PathAccessMetadata> AccessRules);

public enum PrincipalApplicability { No, Yes, Indeterminate }

public interface IPathPrincipalApplicability
{
    PrincipalApplicability Applies(string acePrincipalSid, string targetPrincipalSid);
}

public interface IPathMetadataSource
{
    string Canonicalize(string path);
    IReadOnlyList<string> ExistingComponents(string canonicalPath);

    /// <summary>
    /// Every file and directory below <paramref name="canonicalDirectory"/>, hidden and system
    /// entries included. A reparse point is listed but never descended into.
    /// </summary>
    IReadOnlyList<string> EnumerateTree(string canonicalDirectory);

    PathComponentMetadata Read(string canonicalPath);
    string ResolveTrustedInstallerSid();
}

public sealed record PathTrustDecision(bool IsTrusted, PathTrustCode Code, string Message)
{
    public static PathTrustDecision Allow() => new(true, PathTrustCode.Trusted, "The path trust policy was satisfied.");
    public static PathTrustDecision Deny(PathTrustCode code) => new(false, code, code switch
    {
        PathTrustCode.InvalidPath => "The path is invalid.",
        PathTrustCode.OutsideProgramData => "The policy path is outside the trusted machine-data root.",
        PathTrustCode.MissingComponent => "A required path component is missing.",
        PathTrustCode.ReparsePoint => "A path component is a reparse point.",
        PathTrustCode.UntrustedOwner => "A path component has an untrusted owner.",
        PathTrustCode.WritableByUnprivilegedPrincipal => "A path component is writable by an unprivileged principal.",
        PathTrustCode.NotOnLocalStorage => "The path is not on local storage.",
        PathTrustCode.IdentityChanged => "A path component changed after inspection.",
        _ => "The path trust inspection could not be completed.",
    });
}

/// <param name="LoadedTree">
/// For an executable, the directory it runs from: every entry below it was inspected and bound into
/// <see cref="Components"/>, and revalidation walks it again. Null when only the path was inspected.
/// </param>
public sealed record PathTrustEvidence(
    PathTrustDecision Decision,
    string CanonicalPath,
    IReadOnlyDictionary<string, string> ComponentIdentities,
    IReadOnlyDictionary<string, PathComponentMetadata>? Components = null,
    string? ProductRoot = null,
    string? LoadedTree = null);

public interface IServicePathTrustInspector
{
    PathTrustDecision InspectExecutable(string path);
    PathTrustDecision InspectPolicyStorage(string directory, string policyFile);

    PathTrustEvidence InspectExecutableEvidence(string path) =>
        new(InspectExecutable(path), path, new Dictionary<string, string>());

    PathTrustEvidence InspectPolicyStorageEvidence(string directory, string policyFile) =>
        new(InspectPolicyStorage(directory, policyFile), policyFile, new Dictionary<string, string>());

    PathTrustDecision Revalidate(PathTrustEvidence evidence) =>
        evidence.Decision.IsTrusted ? PathTrustDecision.Deny(PathTrustCode.InspectionFailed) : evidence.Decision;
}

/// <summary>
/// Deterministic owner/ACL policy. Ordered applicable Deny ACEs neutralize matching rights
/// before a later Allow is evaluated. Unknown group membership is never used to neutralize
/// an Allow, so indeterminate applicability remains fail-closed.
/// </summary>
public sealed class ServicePathTrustPolicy
{
    private readonly string _systemSid;
    private readonly string _administratorsSid;
    private readonly string _trustedInstallerSid;
    private readonly IPathPrincipalApplicability _applicability;

    public ServicePathTrustPolicy(
        string systemSid,
        string administratorsSid,
        string trustedInstallerSid,
        IPathPrincipalApplicability? applicability = null)
    {
        _systemSid = systemSid;
        _administratorsSid = administratorsSid;
        _trustedInstallerSid = trustedInstallerSid;
        _applicability = applicability ?? new ConservativePrincipalApplicability();
    }

    /// <param name="isLeafParent">
    /// Whether this component is the directory that directly holds the inspected leaf. Defaults to
    /// the strict reading, so a caller that does not know stays fail-closed.
    /// </param>
    public PathTrustDecision Evaluate(
        PathComponentMetadata component, bool isLeaf, bool isProductPath, bool isLeafParent = true)
    {
        if (!component.Exists) return PathTrustDecision.Deny(PathTrustCode.MissingComponent);
        if (component.IsReparsePoint) return PathTrustDecision.Deny(PathTrustCode.ReparsePoint);
        if (string.IsNullOrWhiteSpace(component.OwnerSid)) return PathTrustDecision.Deny(PathTrustCode.InspectionFailed);
        var trustedOwner = SidEquals(component.OwnerSid, _systemSid) || SidEquals(component.OwnerSid, _administratorsSid) ||
            (SidEquals(component.OwnerSid, _trustedInstallerSid) && !isLeaf && !isProductPath);
        if (!trustedOwner) return PathTrustDecision.Deny(PathTrustCode.UntrustedOwner);
        if (component.AccessRules is null) return PathTrustDecision.Deny(PathTrustCode.InspectionFailed);

        // On a directory that merely contains the next link of the chain, the right to add a child
        // cannot modify, replace, or delete that already-existing, independently protected link:
        // doing so needs Delete/DeleteChildren/ChangePermissions/TakeOwnership, which stay dangerous
        // on every component. Only the directory directly holding the leaf keeps add-child
        // dangerous, because a principal who can create files beside the leaf can plant a
        // side-loadable DLL, or the policy file itself when it does not exist yet. Windows grants
        // Users "Write" on ProgramData and "Create folders" on C:\, so treating add-child as fatal
        // on every ancestor leaves no trustworthy path on a stock machine.
        var benign = isLeaf || isLeafParent
            ? DangerousPathAccess.None
            : DangerousPathAccess.CreateFiles | DangerousPathAccess.CreateDirectories;

        for (var allowIndex = 0; allowIndex < component.AccessRules.Count; allowIndex++)
        {
            var rule = component.AccessRules[allowIndex];
            if (string.IsNullOrWhiteSpace(rule.PrincipalSid)) return PathTrustDecision.Deny(PathTrustCode.InspectionFailed);
            if (!rule.IsAllow || rule.DangerousAccess == DangerousPathAccess.None || IsPrivileged(rule.PrincipalSid))
                continue;
            var effective = rule.DangerousAccess & ~benign;
            // Windows evaluates the ordered DACL. Only an earlier applicable deny can
            // neutralize an allow; a later deny cannot revoke already granted rights.
            for (var denyIndex = 0; denyIndex < allowIndex && effective != DangerousPathAccess.None; denyIndex++)
            {
                var deny = component.AccessRules[denyIndex];
                if (!deny.IsAllow &&
                    _applicability.Applies(deny.PrincipalSid, rule.PrincipalSid) == PrincipalApplicability.Yes)
                    effective &= ~deny.DangerousAccess;
            }
            if (effective != DangerousPathAccess.None)
                return PathTrustDecision.Deny(PathTrustCode.WritableByUnprivilegedPrincipal);
        }
        return PathTrustDecision.Allow();
    }

    private bool IsPrivileged(string sid) => SidEquals(sid, _systemSid) || SidEquals(sid, _administratorsSid) ||
        SidEquals(sid, _trustedInstallerSid);
    private static bool SidEquals(string left, string right) =>
        string.Equals(left, right, StringComparison.OrdinalIgnoreCase);

    private sealed class ConservativePrincipalApplicability : IPathPrincipalApplicability
    {
        public PrincipalApplicability Applies(string acePrincipalSid, string targetPrincipalSid)
        {
            if (SidEquals(acePrincipalSid, targetPrincipalSid) ||
                acePrincipalSid is "S-1-1-0" or "S-1-5-11" or "S-1-5-32-545")
                return PrincipalApplicability.Yes;
            // Unknown group expansion is never used to turn a dangerous Allow into trust.
            return PrincipalApplicability.Indeterminate;
        }
    }
}

public sealed class WindowsServicePathTrustInspector : IServicePathTrustInspector
{
    private readonly IPathMetadataSource _metadata;

    public WindowsServicePathTrustInspector() : this(new WindowsPathMetadataSource()) { }
    public WindowsServicePathTrustInspector(IPathMetadataSource metadata) =>
        _metadata = metadata ?? throw new ArgumentNullException(nameof(metadata));

    public PathTrustDecision InspectExecutable(string path) => InspectExecutableEvidence(path).Decision;
    public PathTrustDecision InspectPolicyStorage(string directory, string policyFile) =>
        InspectPolicyStorageEvidence(directory, policyFile).Decision;

    /// <remarks>
    /// <b>WS-53: the whole directory, not only the path.</b> The executable used to carry its runtime
    /// inside itself; it now loads <c>hostfxr</c>, <c>coreclr</c>, every managed assembly and the
    /// satellite resources from the directory it runs from, all of them as SYSTEM. A Users grant on
    /// one of those files is as good as a Users grant on the executable, and a directory below it
    /// that Users can add to is a planting point, so every entry under the executable's directory is
    /// held to the rule of the executable itself (files) or of its directory (directories).
    /// </remarks>
    public PathTrustEvidence InspectExecutableEvidence(string path) => Inspect(path, null, walkLoadedTree: true);

    public PathTrustEvidence InspectPolicyStorageEvidence(string directory, string policyFile)
    {
        try
        {
            var root = _metadata.Canonicalize(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
            var canonicalDirectory = _metadata.Canonicalize(directory);
            var canonicalFile = _metadata.Canonicalize(policyFile);
            if (!IsContained(root, canonicalDirectory) || !IsContained(canonicalDirectory, canonicalFile))
                return Denied(canonicalFile, PathTrustCode.OutsideProgramData);
            var directoryEvidence = Inspect(canonicalDirectory, root);
            if (!directoryEvidence.Decision.IsTrusted) return directoryEvidence;
            var components = _metadata.ExistingComponents(canonicalFile);
            if (!components.Contains(canonicalFile, StringComparer.OrdinalIgnoreCase)) return directoryEvidence;
            return Inspect(canonicalFile, root);
        }
        catch (ArgumentException) { return Denied(string.Empty, PathTrustCode.InvalidPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SystemException)
        { return Denied(string.Empty, PathTrustCode.InspectionFailed); }
    }

    public PathTrustDecision Revalidate(PathTrustEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (!evidence.Decision.IsTrusted) return evidence.Decision;
        try
        {
            if (evidence.Components is null) return PathTrustDecision.Deny(PathTrustCode.InspectionFailed);
            var currentPaths = _metadata.ExistingComponents(evidence.CanonicalPath)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var listed = evidence.LoadedTree is null ? [] : _metadata.EnumerateTree(evidence.LoadedTree);
            var tree = listed.ToHashSet(StringComparer.OrdinalIgnoreCase);
            // Two names equal but for case (a folder with per-directory case sensitivity) would
            // collapse into one below and hide the second; that is a change, not a match.
            if (tree.Count != listed.Count)
                return PathTrustDecision.Deny(PathTrustCode.IdentityChanged);
            // A file added beside the executable since inspection is as much a change as one replaced.
            if (!currentPaths.Union(tree, StringComparer.OrdinalIgnoreCase).ToHashSet(StringComparer.OrdinalIgnoreCase)
                .SetEquals(evidence.Components.Keys))
                return PathTrustDecision.Deny(PathTrustCode.IdentityChanged);
            var policy = new ServicePathTrustPolicy(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value,
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
                _metadata.ResolveTrustedInstallerSid());
            var leafParent = Path.GetDirectoryName(evidence.CanonicalPath);
            foreach (var pair in evidence.Components)
            {
                var fresh = _metadata.Read(pair.Key);
                if (!string.Equals(fresh.StableIdentity, pair.Value.StableIdentity, StringComparison.Ordinal))
                    return PathTrustDecision.Deny(PathTrustCode.IdentityChanged);
                if (fresh.IsDirectory != pair.Value.IsDirectory)
                    return PathTrustDecision.Deny(PathTrustCode.IdentityChanged);
                var decision = currentPaths.Contains(pair.Key)
                    ? policy.Evaluate(fresh,
                        pair.Key.Equals(evidence.CanonicalPath, StringComparison.OrdinalIgnoreCase),
                        evidence.ProductRoot is not null && IsContained(evidence.ProductRoot, pair.Key),
                        IsLeafParent(pair.Key, leafParent))
                    : EvaluateTreeEntry(policy, fresh);
                if (!decision.IsTrusted) return decision;
            }
            return PathTrustDecision.Allow();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SystemException)
        { return PathTrustDecision.Deny(PathTrustCode.InspectionFailed); }
    }

    private PathTrustEvidence Inspect(string path, string? productRoot, bool walkLoadedTree = false)
    {
        try
        {
            var canonical = _metadata.Canonicalize(path);
            // Refused before a single component is opened. Everything below asks the filesystem who
            // owns a path and what its ACL grants; on a remote path the answers come from the
            // server, so an attacker who controls it also controls this decision. And reaching a
            // UNC path at all makes a SYSTEM service authenticate to that host as the machine
            // account, which is a coercion primitive this check would be handing out for free.
            if (!IsOnLocalStorage(canonical))
                return Denied(canonical, PathTrustCode.NotOnLocalStorage);
            var components = _metadata.ExistingComponents(canonical);
            if (!components.Contains(canonical, StringComparer.OrdinalIgnoreCase))
                return Denied(canonical, PathTrustCode.MissingComponent);
            var policy = new ServicePathTrustPolicy(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value,
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
                _metadata.ResolveTrustedInstallerSid());
            var identities = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var metadata = new Dictionary<string, PathComponentMetadata>(StringComparer.OrdinalIgnoreCase);
            var leafParent = Path.GetDirectoryName(canonical);
            // A service image belongs in a folder of its own. In a drive root, the folder the
            // runtime is loaded from would be the whole volume.
            if (walkLoadedTree && (leafParent is null || IsDriveRoot(leafParent)))
                return Denied(canonical, PathTrustCode.InvalidPath);
            foreach (var componentPath in components)
            {
                var component = _metadata.Read(componentPath);
                var decision = policy.Evaluate(component,
                    componentPath.Equals(canonical, StringComparison.OrdinalIgnoreCase),
                    productRoot is not null && IsContained(productRoot, componentPath),
                    IsLeafParent(componentPath, leafParent));
                if (!decision.IsTrusted) return new(decision, canonical, identities, metadata, productRoot);
                if (string.IsNullOrWhiteSpace(component.StableIdentity)) return Denied(canonical, PathTrustCode.InspectionFailed);
                identities.Add(componentPath, component.StableIdentity);
                metadata.Add(componentPath, component);
            }
            if (!walkLoadedTree || leafParent is null)
                return new(PathTrustDecision.Allow(), canonical, identities, metadata, productRoot);

            foreach (var entryPath in _metadata.EnumerateTree(leafParent))
            {
                // The executable itself was inspected above, as the leaf of its path.
                if (metadata.ContainsKey(entryPath)) continue;
                var entry = _metadata.Read(entryPath);
                var decision = EvaluateTreeEntry(policy, entry);
                if (!decision.IsTrusted) return new(decision, canonical, identities, metadata, productRoot);
                if (string.IsNullOrWhiteSpace(entry.StableIdentity)) return Denied(canonical, PathTrustCode.InspectionFailed);
                identities.Add(entryPath, entry.StableIdentity);
                metadata.Add(entryPath, entry);
            }
            return new(PathTrustDecision.Allow(), canonical, identities, metadata, productRoot, leafParent);
        }
        catch (ArgumentException) { return Denied(string.Empty, PathTrustCode.InvalidPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SystemException)
        { return Denied(string.Empty, PathTrustCode.InspectionFailed); }
    }

    /// <summary>
    /// Whether <paramref name="canonical"/> names something on this machine's own storage.
    /// </summary>
    /// <remarks>
    /// The syntactic half is decisive: a path beginning <c>\\</c> is a UNC share or a
    /// device-namespace path, and one that is not rooted cannot be reasoned about at all.
    ///
    /// The drive-type half denies only when Windows positively reports the root as a network drive.
    /// A mapped drive is not a supported location for a service image anyway - the SCM resolves the
    /// image long before the network exists - so this is defence in depth, and an unreadable or
    /// unrecognised root must not be turned into a service that refuses to start.
    /// </remarks>
    internal static bool IsOnLocalStorage(string? canonical)
    {
        if (string.IsNullOrWhiteSpace(canonical) || !Path.IsPathRooted(canonical))
        {
            return false;
        }
        if (canonical.StartsWith(@"\\", StringComparison.Ordinal)
            || canonical.StartsWith("//", StringComparison.Ordinal))
        {
            return false;
        }
        try
        {
            var root = Path.GetPathRoot(canonical);
            return string.IsNullOrEmpty(root)
                || new DriveInfo(root).DriveType != DriveType.Network;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException
                                     or UnauthorizedAccessException or SystemException)
        {
            // Not proof of anything. The syntactic test above already refused the case that matters.
            return true;
        }
    }

    /// <summary>
    /// One rule for an entry of the loaded tree, in inspection and revalidation alike: a file is held
    /// to the executable's rule, a directory to the rule of the directory that holds the executable,
    /// so no one unprivileged may change a file or add one anywhere the runtime is loaded from.
    /// </summary>
    private static PathTrustDecision EvaluateTreeEntry(ServicePathTrustPolicy policy, PathComponentMetadata entry) =>
        policy.Evaluate(entry, isLeaf: !entry.IsDirectory, isProductPath: false, isLeafParent: entry.IsDirectory);

    private static bool IsDriveRoot(string directory) =>
        string.Equals(Path.TrimEndingDirectorySeparator(directory),
            Path.TrimEndingDirectorySeparator(Path.GetPathRoot(directory) ?? string.Empty),
            StringComparison.OrdinalIgnoreCase);

    private static bool IsLeafParent(string componentPath, string? leafParent) =>
        leafParent is not null && componentPath.Equals(leafParent, StringComparison.OrdinalIgnoreCase);

    private static PathTrustEvidence Denied(string path, PathTrustCode code) =>
        new(PathTrustDecision.Deny(code), path, new Dictionary<string, string>());
    private static bool IsContained(string root, string path) => path.Equals(root, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
}

[StructLayout(LayoutKind.Explicit, Size = 16)]
internal struct FileId128
{
    [FieldOffset(0)]
    public ulong Part0;

    [FieldOffset(8)]
    public ulong Part1;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FileIdInfo
{
    public ulong VolumeSerialNumber;
    public FileId128 FileId;
}

internal enum FileInfoByHandleClass
{
    FileIdInfo = 18,
}

public sealed partial class WindowsPathMetadataSource : IPathMetadataSource
{
    public string Canonicalize(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Path.IsPathFullyQualified(path)) throw new ArgumentException("Path must be absolute.", nameof(path));
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    public IReadOnlyList<string> ExistingComponents(string canonicalPath)
    {
        var stack = new Stack<string>();
        for (var current = canonicalPath; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            if (File.Exists(current) || Directory.Exists(current)) stack.Push(current);
            if (string.Equals(current, Path.GetPathRoot(current), StringComparison.OrdinalIgnoreCase)) break;
        }
        return stack.ToArray();
    }

    // Nothing is skipped (the defaults leave out hidden and system entries, and a hidden DLL loads
    // like any other) and nothing unreadable is ignored: an entry this cannot see is an entry the
    // decision would not cover, so the walk throws and the caller refuses.
    private static readonly EnumerationOptions EveryEntry = new()
    {
        AttributesToSkip = 0,
        IgnoreInaccessible = false,
        RecurseSubdirectories = false,
        ReturnSpecialDirectories = false,
    };

    public IReadOnlyList<string> EnumerateTree(string canonicalDirectory)
    {
        var entries = new List<string>();
        var pending = new Stack<string>();
        pending.Push(canonicalDirectory);
        while (pending.Count > 0)
        {
            foreach (var entry in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos("*", EveryEntry))
            {
                entries.Add(entry.FullName);
                // Listed, so the policy sees it and refuses it; never followed, so the walk neither
                // inspects what it points at nor loops through it.
                if ((entry.Attributes & FileAttributes.Directory) != 0
                    && (entry.Attributes & FileAttributes.ReparsePoint) == 0)
                    pending.Push(entry.FullName);
            }
        }
        entries.Sort(StringComparer.OrdinalIgnoreCase);
        return entries;
    }

    public PathComponentMetadata Read(string canonicalPath)
    {
        var attributes = File.GetAttributes(canonicalPath);
        var directory = (attributes & FileAttributes.Directory) != 0;
        var identityBefore = ReadStableIdentity(canonicalPath, directory);
        var security = directory ? (FileSystemSecurity)new DirectoryInfo(canonicalPath).GetAccessControl() :
            new FileInfo(canonicalPath).GetAccessControl();
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            // Inherit-only ACEs (PropagationFlags.InheritOnly) are templates that Windows applies to
            // child objects only; they grant no access to this component itself, so evaluating them
            // against it would flag phantom rights. Windows' own access check ignores them here too.
            .Where(rule => (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0)
            .Select(rule => new PathAccessMetadata(rule.IdentityReference.Value,
                rule.AccessControlType == AccessControlType.Allow, rule.IsInherited,
                ServicePathRights.Map(rule.FileSystemRights, directory))).ToArray();
        var identityAfter = ReadStableIdentity(canonicalPath, directory);
        if (!string.Equals(identityBefore, identityAfter, StringComparison.Ordinal))
            throw new IOException("Path identity changed during metadata inspection.");
        return new(canonicalPath, true, directory, (attributes & FileAttributes.ReparsePoint) != 0,
            (security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)?.Value,
            identityAfter, rules);
    }

    public string ResolveTrustedInstallerSid() =>
        ((SecurityIdentifier)new NTAccount("NT SERVICE", "TrustedInstaller")
            .Translate(typeof(SecurityIdentifier))).Value;

    private static string ReadStableIdentity(string path, bool directory)
    {
        using var handle = CreateFileW(path, 0x80, 0x7, IntPtr.Zero, 3,
            0x00200000u | (directory ? 0x02000000u : 0), IntPtr.Zero);
        if (handle.IsInvalid || !GetFileInformationByHandleEx(handle, FileInfoByHandleClass.FileIdInfo,
                out var info, checked((uint)Marshal.SizeOf<FileIdInfo>())))
            throw new IOException("Stable path identity inspection failed.");
        return FormatStableIdentity(info);
    }

    internal static string FormatStableIdentity(FileIdInfo info) =>
        $"{info.VolumeSerialNumber:X16}:{info.FileId.Part0:X16}{info.FileId.Part1:X16}";

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafeFileHandle CreateFileW(string fileName, uint desiredAccess, uint shareMode,
        IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(SafeFileHandle file,
        FileInfoByHandleClass fileInformationClass, out FileIdInfo information, uint bufferSize);
}

using System.Security.AccessControl;
using WinSight.FirewallService;
using Xunit;

namespace WinSight.FirewallService.Tests;

public sealed class ServicePathRightsTests
{
    // Regression for the composite-mask defect: Modify/FullControl share the Read/Execute bits, so a
    // bitwise-AND-non-zero probe against them mis-classified a plain Read&Execute grant as writable.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Map_ReadAndExecute_IsNotDangerous(bool isDirectory) =>
        Assert.Equal(DangerousPathAccess.None,
            ServicePathRights.Map(FileSystemRights.ReadAndExecute, isDirectory));

    [Theory]
    [InlineData(FileSystemRights.Read)]
    [InlineData(FileSystemRights.ReadAndExecute)]
    [InlineData(FileSystemRights.ListDirectory | FileSystemRights.Traverse | FileSystemRights.ReadAttributes)]
    public void Map_ReadOnlyRights_AreNeverDangerous(FileSystemRights rights)
    {
        Assert.Equal(DangerousPathAccess.None, ServicePathRights.Map(rights, isDirectory: true));
        Assert.Equal(DangerousPathAccess.None, ServicePathRights.Map(rights, isDirectory: false));
    }

    // A genuine Modify/FullControl grant must still be detected via the atomic bits it contains.
    [Fact]
    public void Map_Modify_OnFile_FlagsWriteData() =>
        Assert.True(ServicePathRights.Map(FileSystemRights.Modify, isDirectory: false)
            .HasFlag(DangerousPathAccess.WriteData));

    [Fact]
    public void Map_FullControl_OnFile_FlagsWriteAndDeleteAndOwnership()
    {
        var mapped = ServicePathRights.Map(FileSystemRights.FullControl, isDirectory: false);
        Assert.True(mapped.HasFlag(DangerousPathAccess.WriteData));
        Assert.True(mapped.HasFlag(DangerousPathAccess.Delete));
        Assert.True(mapped.HasFlag(DangerousPathAccess.ChangePermissions));
        Assert.True(mapped.HasFlag(DangerousPathAccess.TakeOwnership));
    }

    // CreateDirectories == AppendData (0x4): benign on a directory (adding a sub-directory cannot
    // tamper with an existing protected child) but dangerous on a file (appending grows the binary).
    [Fact]
    public void Map_CreateDirectories_OnDirectory_IsBenign() =>
        Assert.Equal(DangerousPathAccess.None,
            ServicePathRights.Map(FileSystemRights.CreateDirectories, isDirectory: true));

    [Fact]
    public void Map_AppendData_OnFile_IsDangerous() =>
        Assert.Equal(DangerousPathAccess.AppendData,
            ServicePathRights.Map(FileSystemRights.AppendData, isDirectory: false));

    // CreateFiles == WriteData (0x2): planting a file in a directory enables DLL side-loading.
    [Fact]
    public void Map_CreateFiles_OnDirectory_IsDangerous() =>
        Assert.Equal(DangerousPathAccess.CreateFiles,
            ServicePathRights.Map(FileSystemRights.CreateFiles, isDirectory: true));

    [Fact]
    public void Map_WriteData_OnFile_IsDangerous() =>
        Assert.Equal(DangerousPathAccess.WriteData,
            ServicePathRights.Map(FileSystemRights.WriteData, isDirectory: false));

    [Theory]
    [InlineData(FileSystemRights.Delete, DangerousPathAccess.Delete)]
    [InlineData(FileSystemRights.DeleteSubdirectoriesAndFiles, DangerousPathAccess.DeleteChildren)]
    [InlineData(FileSystemRights.ChangePermissions, DangerousPathAccess.ChangePermissions)]
    [InlineData(FileSystemRights.TakeOwnership, DangerousPathAccess.TakeOwnership)]
    public void Map_TamperRights_AreDangerousOnAnyType(FileSystemRights rights, DangerousPathAccess expected)
    {
        Assert.Equal(expected, ServicePathRights.Map(rights, isDirectory: true));
        Assert.Equal(expected, ServicePathRights.Map(rights, isDirectory: false));
    }
}

public sealed class ServicePathTrustPolicyTests
{
    private const string SystemSid = "S-1-5-18";
    private const string AdministratorsSid = "S-1-5-32-544";
    private const string TrustedInstallerSid = "S-1-5-80-956008885";
    private const string UserSid = "S-1-5-21-1000";
    private readonly ServicePathTrustPolicy _policy = new(SystemSid, AdministratorsSid, TrustedInstallerSid);

    [Theory]
    [InlineData(SystemSid, true, false, true)]
    [InlineData(AdministratorsSid, true, true, true)]
    [InlineData(TrustedInstallerSid, false, false, true)]
    [InlineData(TrustedInstallerSid, true, false, false)]
    [InlineData(TrustedInstallerSid, false, true, false)]
    [InlineData(UserSid, false, false, false)]
    public void Evaluate_OwnerMatrix(string owner, bool isLeaf, bool isProductPath, bool trusted)
    {
        var decision = _policy.Evaluate(Component(owner: owner), isLeaf, isProductPath);
        Assert.Equal(trusted, decision.IsTrusted);
        Assert.Equal(trusted ? PathTrustCode.Trusted : PathTrustCode.UntrustedOwner, decision.Code);
    }

    [Theory]
    [InlineData(true, false, DangerousPathAccess.WriteData, PathTrustCode.WritableByUnprivilegedPrincipal)]
    [InlineData(true, true, DangerousPathAccess.DeleteChildren, PathTrustCode.WritableByUnprivilegedPrincipal)]
    [InlineData(false, false, DangerousPathAccess.TakeOwnership, PathTrustCode.Trusted)]
    [InlineData(false, true, DangerousPathAccess.ChangePermissions, PathTrustCode.Trusted)]
    [InlineData(true, false, DangerousPathAccess.None, PathTrustCode.Trusted)]
    public void Evaluate_ConservativeAllowDenyAndInheritanceMatrix(
        bool allow, bool inherited, DangerousPathAccess access, PathTrustCode expected)
    {
        var component = Component(rules: [new(UserSid, allow, inherited, access)]);
        Assert.Equal(expected, _policy.Evaluate(component, isLeaf: true, isProductPath: false).Code);
    }

    // Windows grants Users "Write" on ProgramData and "Create folders" on C:\. Adding a new child
    // there cannot touch the already-existing, independently protected next link of the chain, so
    // an ancestor that only grants add-child rights stays trusted; otherwise no path on a stock
    // machine would ever be trustworthy.
    [Theory]
    [InlineData(DangerousPathAccess.CreateFiles)]
    [InlineData(DangerousPathAccess.CreateDirectories)]
    [InlineData(DangerousPathAccess.CreateFiles | DangerousPathAccess.CreateDirectories)]
    public void Evaluate_AddChildRightsOnAnAncestor_AreBenign(DangerousPathAccess access)
    {
        var component = Component(rules: [new(UserSid, true, true, access)]);
        Assert.True(_policy.Evaluate(component, isLeaf: false, isProductPath: false, isLeafParent: false).IsTrusted);
    }

    // But the directory directly holding the leaf is where a planted sibling lands: a side-loadable
    // DLL next to the service exe, or the policy file itself before it exists.
    [Theory]
    [InlineData(DangerousPathAccess.CreateFiles)]
    [InlineData(DangerousPathAccess.CreateDirectories)]
    public void Evaluate_AddChildRightsOnTheLeafParent_AreDangerous(DangerousPathAccess access)
    {
        var component = Component(rules: [new(UserSid, true, true, access)]);
        Assert.Equal(PathTrustCode.WritableByUnprivilegedPrincipal,
            _policy.Evaluate(component, isLeaf: false, isProductPath: false, isLeafParent: true).Code);
    }

    // Tampering with the existing next link needs these, so they stay fatal wherever they appear.
    [Theory]
    [InlineData(DangerousPathAccess.Delete)]
    [InlineData(DangerousPathAccess.DeleteChildren)]
    [InlineData(DangerousPathAccess.ChangePermissions)]
    [InlineData(DangerousPathAccess.TakeOwnership)]
    public void Evaluate_TamperRightsOnAnAncestor_StayDangerous(DangerousPathAccess access)
    {
        var component = Component(rules: [new(UserSid, true, true, access)]);
        Assert.Equal(PathTrustCode.WritableByUnprivilegedPrincipal,
            _policy.Evaluate(component, isLeaf: false, isProductPath: false, isLeafParent: false).Code);
    }

    // A caller that does not say stays fail-closed.
    [Fact]
    public void Evaluate_IsLeafParentDefaultsToTheStrictReading()
    {
        var component = Component(rules: [new(UserSid, true, true, DangerousPathAccess.CreateFiles)]);
        Assert.Equal(PathTrustCode.WritableByUnprivilegedPrincipal,
            _policy.Evaluate(component, isLeaf: false, isProductPath: false).Code);
    }

    [Theory]
    [InlineData(SystemSid)]
    [InlineData(AdministratorsSid)]
    [InlineData(TrustedInstallerSid)]
    public void Evaluate_PrivilegedDangerousAllow_IsTrusted(string principal)
    {
        var component = Component(rules: [new(principal, true, true, DangerousPathAccess.Delete)]);
        Assert.True(_policy.Evaluate(component, isLeaf: true, isProductPath: false).IsTrusted);
    }

    [Fact]
    public void EffectiveRights_EarlierApplicableDenyNeutralizesAllow_ButLaterDenyDoesNot()
    {
        var deny = new PathAccessMetadata(UserSid, false, false, DangerousPathAccess.WriteData);
        var allow = new PathAccessMetadata(UserSid, true, true, DangerousPathAccess.WriteData);

        Assert.True(_policy.Evaluate(Component(rules: [deny, allow]), true, false).IsTrusted);
        Assert.Equal(PathTrustCode.WritableByUnprivilegedPrincipal,
            _policy.Evaluate(Component(rules: [allow, deny]), true, false).Code);
    }

    [Theory]
    [InlineData(PrincipalApplicability.Yes, PathTrustCode.Trusted)]
    [InlineData(PrincipalApplicability.No, PathTrustCode.WritableByUnprivilegedPrincipal)]
    [InlineData(PrincipalApplicability.Indeterminate, PathTrustCode.WritableByUnprivilegedPrincipal)]
    public void EffectiveRights_PrincipalApplicabilityFailsClosed(
        PrincipalApplicability applicability, PathTrustCode expected)
    {
        var policy = new ServicePathTrustPolicy(SystemSid, AdministratorsSid, TrustedInstallerSid,
            new FixedApplicability(applicability));
        var rules = new[]
        {
            new PathAccessMetadata("group", false, true, DangerousPathAccess.Delete),
            new PathAccessMetadata(UserSid, true, false, DangerousPathAccess.Delete),
        };

        Assert.Equal(expected, policy.Evaluate(Component(rules: rules), true, false).Code);
    }

    private sealed class FixedApplicability(PrincipalApplicability result) : IPathPrincipalApplicability
    {
        public PrincipalApplicability Applies(string acePrincipalSid, string targetPrincipalSid) => result;
    }

    private static PathComponentMetadata Component(
        string owner = SystemSid,
        IReadOnlyList<PathAccessMetadata>? rules = null) =>
        new(@"C:\trusted\service.exe", true, false, false, owner, "identity-1", rules ?? []);
}

public sealed class WindowsServicePathTrustInspectorTests
{
    [Fact]
    public void InspectExecutable_NestedReparsePoint_Denies()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.Components[@"C:\trusted"] = source.Components[@"C:\trusted"] with { IsReparsePoint = true };
        Assert.Equal(PathTrustCode.ReparsePoint,
            new WindowsServicePathTrustInspector(source).InspectExecutable(@"C:\trusted\service.exe").Code);
    }

    [Fact]
    public void InspectExecutable_MetadataReadFailure_DeniesWithStableCode()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.ThrowOnRead = @"C:\trusted";
        Assert.Equal(PathTrustCode.InspectionFailed,
            new WindowsServicePathTrustInspector(source).InspectExecutable(@"C:\trusted\service.exe").Code);
    }

    [Fact]
    public void InspectExecutable_TrustedInstallerSidResolutionFailure_Denies()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.FailSidResolution = true;
        Assert.Equal(PathTrustCode.InspectionFailed,
            new WindowsServicePathTrustInspector(source).InspectExecutable(@"C:\trusted\service.exe").Code);
    }

    [Fact]
    public void Evidence_BindsEveryComponentAndRevalidateDetectsIdentityChange()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        var inspector = new WindowsServicePathTrustInspector(source);
        var evidence = inspector.InspectExecutableEvidence(@"C:\trusted\service.exe");
        Assert.True(evidence.Decision.IsTrusted);
        Assert.Equal(3, evidence.ComponentIdentities.Count);

        source.Components[@"C:\trusted"] = source.Components[@"C:\trusted"] with { StableIdentity = "changed" };
        Assert.Equal(PathTrustCode.IdentityChanged, inspector.Revalidate(evidence).Code);
    }

    [Theory]
    [InlineData("owner", PathTrustCode.UntrustedOwner)]
    [InlineData("acl", PathTrustCode.WritableByUnprivilegedPrincipal)]
    [InlineData("reparse", PathTrustCode.ReparsePoint)]
    [InlineData("type", PathTrustCode.IdentityChanged)]
    [InlineData("topology", PathTrustCode.IdentityChanged)]
    public void RevalidateTrustMetadata_SameIdentityButTrustMetadataChangeDenies(string mutation, PathTrustCode expected)
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        var inspector = new WindowsServicePathTrustInspector(source);
        var evidence = inspector.InspectExecutableEvidence(@"C:\trusted\service.exe");
        var current = source.Components[@"C:\trusted"];
        if (mutation == "owner") source.Components[@"C:\trusted"] = current with { OwnerSid = "S-1-5-21-1000" };
        if (mutation == "acl") source.Components[@"C:\trusted"] = current with
        {
            AccessRules = [new("S-1-5-21-1000", true, false, DangerousPathAccess.WriteData)],
        };
        if (mutation == "reparse") source.Components[@"C:\trusted"] = current with { IsReparsePoint = true };
        if (mutation == "type") source.Components[@"C:\trusted"] = current with { IsDirectory = false };
        if (mutation == "topology") source.Components.Remove(@"C:\trusted");

        Assert.Equal(expected, inspector.Revalidate(evidence).Code);
    }

    // WS-53. The service is no longer one self-contained file: it loads its runtime (hostfxr,
    // coreclr, every managed assembly, satellite resources) from the directory it is installed in.
    // Each of those files runs as SYSTEM as surely as the executable does, so the trust decision has
    // to cover all of them, not only the path that leads to the executable.

    [Fact]
    public void InspectExecutable_TrustedSiblingRuntimeFiles_AreBoundIntoTheEvidence()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.AddFile(@"C:\trusted\coreclr.dll");
        source.AddDirectory(@"C:\trusted\fr");
        source.AddFile(@"C:\trusted\fr\System.Private.CoreLib.resources.dll");

        var evidence = new WindowsServicePathTrustInspector(source)
            .InspectExecutableEvidence(@"C:\trusted\service.exe");

        Assert.True(evidence.Decision.IsTrusted);
        Assert.Equal(6, evidence.ComponentIdentities.Count);
        Assert.Contains(@"C:\trusted\fr\System.Private.CoreLib.resources.dll", evidence.ComponentIdentities.Keys);
    }

    [Theory]
    [InlineData(@"C:\trusted\coreclr.dll", "acl", PathTrustCode.WritableByUnprivilegedPrincipal)]
    [InlineData(@"C:\trusted\coreclr.dll", "owner", PathTrustCode.UntrustedOwner)]
    [InlineData(@"C:\trusted\coreclr.dll", "reparse", PathTrustCode.ReparsePoint)]
    [InlineData(@"C:\trusted\fr", "plant", PathTrustCode.WritableByUnprivilegedPrincipal)]
    [InlineData(@"C:\trusted\fr", "reparse", PathTrustCode.ReparsePoint)]
    [InlineData(@"C:\trusted\fr\System.Private.CoreLib.resources.dll", "acl", PathTrustCode.WritableByUnprivilegedPrincipal)]
    public void InspectExecutable_AnyUntrustedEntryOfTheProductDirectory_Denies(
        string target, string mutation, PathTrustCode expected)
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.AddFile(@"C:\trusted\coreclr.dll");
        source.AddDirectory(@"C:\trusted\fr");
        source.AddFile(@"C:\trusted\fr\System.Private.CoreLib.resources.dll");
        source.Components[target] = Mutate(source.Components[target], mutation);

        Assert.Equal(expected,
            new WindowsServicePathTrustInspector(source).InspectExecutable(@"C:\trusted\service.exe").Code);
    }

    [Fact]
    public void InspectExecutable_TreeEnumerationFailure_DeniesWithStableCode()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.ThrowOnEnumerate = true;
        Assert.Equal(PathTrustCode.InspectionFailed,
            new WindowsServicePathTrustInspector(source).InspectExecutable(@"C:\trusted\service.exe").Code);
    }

    [Theory]
    [InlineData("added")]
    [InlineData("removed")]
    public void Revalidate_ProductDirectoryChangedAfterInspection_Denies(string change)
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.AddFile(@"C:\trusted\coreclr.dll");
        var inspector = new WindowsServicePathTrustInspector(source);
        var evidence = inspector.InspectExecutableEvidence(@"C:\trusted\service.exe");
        Assert.True(evidence.Decision.IsTrusted);

        if (change == "added") source.AddFile(@"C:\trusted\version.dll");
        else source.Components.Remove(@"C:\trusted\coreclr.dll");

        Assert.Equal(PathTrustCode.IdentityChanged, inspector.Revalidate(evidence).Code);
    }

    [Fact]
    public void Revalidate_SiblingPermissionsChangedAfterInspection_Denies()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.AddFile(@"C:\trusted\coreclr.dll");
        var inspector = new WindowsServicePathTrustInspector(source);
        var evidence = inspector.InspectExecutableEvidence(@"C:\trusted\service.exe");

        source.Components[@"C:\trusted\coreclr.dll"] = Mutate(source.Components[@"C:\trusted\coreclr.dll"], "acl");

        Assert.Equal(PathTrustCode.WritableByUnprivilegedPrincipal, inspector.Revalidate(evidence).Code);
    }

    /// <summary>
    /// A folder of the tree is held to the rule of the executable's own folder on revalidation too:
    /// a Users "create files" grant is benign on an ancestor, so this fails only if revalidation
    /// still knows the folder is part of the loaded tree.
    /// </summary>
    [Theory]
    [InlineData("plant", PathTrustCode.WritableByUnprivilegedPrincipal)]
    [InlineData("reparse", PathTrustCode.ReparsePoint)]
    public void Revalidate_TreeDirectoryChangedAfterInspection_Denies(string mutation, PathTrustCode expected)
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.AddDirectory(@"C:\trusted\fr");
        var inspector = new WindowsServicePathTrustInspector(source);
        var evidence = inspector.InspectExecutableEvidence(@"C:\trusted\service.exe");
        Assert.True(evidence.Decision.IsTrusted);

        source.Components[@"C:\trusted\fr"] = Mutate(source.Components[@"C:\trusted\fr"], mutation);

        Assert.Equal(expected, inspector.Revalidate(evidence).Code);
    }

    [Fact]
    public void Revalidate_TreeEnumerationFailure_Denies()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.AddFile(@"C:\trusted\coreclr.dll");
        var inspector = new WindowsServicePathTrustInspector(source);
        var evidence = inspector.InspectExecutableEvidence(@"C:\trusted\service.exe");

        source.ThrowOnEnumerate = true;

        Assert.Equal(PathTrustCode.InspectionFailed, inspector.Revalidate(evidence).Code);
    }

    /// <summary>
    /// A folder with per-directory case sensitivity can hold <c>a.dll</c> beside <c>A.dll</c>. The
    /// comparison is case-insensitive, so the added name must not vanish into the existing one.
    /// </summary>
    [Fact]
    public void Revalidate_NameAddedThatDiffersOnlyByCase_Denies()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.AddFile(@"C:\trusted\A.dll");
        var inspector = new WindowsServicePathTrustInspector(source);
        var evidence = inspector.InspectExecutableEvidence(@"C:\trusted\service.exe");

        source.ExtraTreeEntries.Add(@"C:\trusted\a.dll");

        Assert.Equal(PathTrustCode.IdentityChanged, inspector.Revalidate(evidence).Code);
    }

    /// <summary>
    /// An executable in a drive root would make the walk cover the whole volume. A service image
    /// belongs in its own folder; this one is refused instead.
    /// </summary>
    [Fact]
    public void InspectExecutable_ExecutableAtADriveRoot_Denies()
    {
        var source = new FakeMetadata();
        source.Components[@"C:\"] = new(@"C:\", true, true, false, "S-1-5-18", @"C:\", []);
        source.AddFile(@"C:\service.exe");

        Assert.Equal(PathTrustCode.InvalidPath,
            new WindowsServicePathTrustInspector(source).InspectExecutable(@"C:\service.exe").Code);
        Assert.Equal(0, source.TreeEnumerations);
    }

    [Fact]
    public void Revalidate_UnchangedProductDirectory_StaysTrusted()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        source.AddFile(@"C:\trusted\coreclr.dll");
        source.AddDirectory(@"C:\trusted\fr");
        var inspector = new WindowsServicePathTrustInspector(source);
        var evidence = inspector.InspectExecutableEvidence(@"C:\trusted\service.exe");

        Assert.True(inspector.Revalidate(evidence).IsTrusted);
    }

    /// <summary>
    /// The policy file is read, not loaded: storage inspection keeps its own scope and does not walk
    /// the files beside it.
    /// </summary>
    [Fact]
    public void InspectPolicyStorage_DoesNotWalkTheDirectoryTree()
    {
        var source = FakeMetadata.Trusted(@"C:\trusted\service.exe");
        _ = new WindowsServicePathTrustInspector(source).InspectPolicyStorageEvidence(
            @"C:\ProgramData\WinSight", @"C:\ProgramData\WinSight\policy.json");
        Assert.Equal(0, source.TreeEnumerations);
    }

    private static PathComponentMetadata Mutate(PathComponentMetadata component, string mutation) => mutation switch
    {
        "acl" => component with { AccessRules = [new("S-1-5-32-545", true, false, DangerousPathAccess.WriteData)] },
        "plant" => component with { AccessRules = [new("S-1-5-32-545", true, false, DangerousPathAccess.CreateFiles)] },
        "owner" => component with { OwnerSid = "S-1-5-21-1000" },
        "reparse" => component with { IsReparsePoint = true },
        _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
    };

    private sealed class FakeMetadata : IPathMetadataSource
    {
        public Dictionary<string, PathComponentMetadata> Components { get; } =
            new(StringComparer.OrdinalIgnoreCase);
        public string? ThrowOnRead { get; set; }
        public bool FailSidResolution { get; set; }
        public bool ThrowOnEnumerate { get; set; }
        public int TreeEnumerations { get; private set; }
        /// <summary>Names the walk returns beyond <see cref="Components"/>, as a case-sensitive folder would.</summary>
        public List<string> ExtraTreeEntries { get; } = [];

        public static FakeMetadata Trusted(string leaf)
        {
            var source = new FakeMetadata();
            foreach (var path in new[] { @"C:\", @"C:\trusted", leaf })
                source.Components[path] = new(path, true, path != leaf, false, "S-1-5-18", path, []);
            return source;
        }

        public void AddFile(string path) => Components[path] = new(path, true, false, false, "S-1-5-18", path, []);
        public void AddDirectory(string path) => Components[path] = new(path, true, true, false, "S-1-5-18", path, []);

        public string Canonicalize(string path) => path;
        public IReadOnlyList<string> ExistingComponents(string canonicalPath) =>
            Components.Keys.Where(path => canonicalPath.Equals(path, StringComparison.OrdinalIgnoreCase)
                    || canonicalPath.StartsWith(path.TrimEnd('\\') + @"\", StringComparison.OrdinalIgnoreCase))
                .OrderBy(path => path.Length).ToArray();
        public IReadOnlyList<string> EnumerateTree(string directory)
        {
            TreeEnumerations++;
            if (ThrowOnEnumerate) throw new UnauthorizedAccessException("synthetic");
            var prefix = directory.TrimEnd('\\') + @"\";
            // Like the real source: what lies under a reparse point is not listed, the point itself is.
            var reparse = Components.Values.Where(c => c.IsReparsePoint && c.IsDirectory)
                .Select(c => c.CanonicalPath.TrimEnd('\\') + @"\").ToArray();
            return Components.Keys
                .Where(path => path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .Where(path => !reparse.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase)))
                .Concat(ExtraTreeEntries)
                .OrderBy(path => path, StringComparer.OrdinalIgnoreCase).ToArray();
        }
        public PathComponentMetadata Read(string canonicalPath)
        {
            if (string.Equals(ThrowOnRead, canonicalPath, StringComparison.OrdinalIgnoreCase)) throw new IOException("synthetic");
            return Components[canonicalPath];
        }
        public string ResolveTrustedInstallerSid() => FailSidResolution
            ? throw new System.Security.Principal.IdentityNotMappedException("synthetic")
            : "S-1-5-80-956008885";
    }

    /// <summary>
    /// A grant spelled with the generic bits is still dangerous.
    /// </summary>
    /// <remarks>
    /// <b>The hole this closes.</b> Every test above tests a specific right against a mask read
    /// straight out of the DACL, and .NET returns that mask exactly as stored - it does not apply
    /// the object's generic mapping. <c>GENERIC_ALL</c> is <c>0x10000000</c> and shares no bit with
    /// WriteData, Delete, ChangePermissions or TakeOwnership, so a path component granting Users
    /// <c>(GA)</c> mapped to <c>None</c> and the component was trusted. That is a path an
    /// unprivileged account fully controls, accepted by the check whose entire job is to refuse
    /// exactly that - and the service loads its policy from it as SYSTEM.
    /// </remarks>
    [Theory]
    [InlineData(0x10000000u, true)]
    [InlineData(0x10000000u, false)]
    [InlineData(0x40000000u, true)]
    [InlineData(0x40000000u, false)]
    public void AGenericGrantIsDecodedAsDangerous(uint generic, bool isDirectory) =>
        Assert.NotEqual(
            DangerousPathAccess.None,
            ServicePathRights.Map(unchecked((FileSystemRights)(int)generic), isDirectory));

    /// <summary>
    /// GENERIC_ALL must decode to the rights that let a principal replace or re-permission the
    /// component, not merely to the write bit.
    /// </summary>
    [Fact]
    public void GenericAllDecodesToReplacementAndOwnershipRights()
    {
        var mapped = ServicePathRights.Map(
            unchecked((FileSystemRights)0x10000000), isDirectory: false);

        Assert.True(mapped.HasFlag(DangerousPathAccess.WriteData));
        Assert.True(mapped.HasFlag(DangerousPathAccess.Delete));
        Assert.True(mapped.HasFlag(DangerousPathAccess.ChangePermissions));
        Assert.True(mapped.HasFlag(DangerousPathAccess.TakeOwnership));
    }

    /// <summary>
    /// Expansion must not invent danger. A generic read or execute grant stays harmless, or no path
    /// on a stock machine could ever be trusted - which is the failure mode that made the composite
    /// Modify/FullControl probe wrong in the first place.
    /// </summary>
    [Theory]
    [InlineData(0x80000000u)]
    [InlineData(0x20000000u)]
    public void AGenericReadOrExecuteGrantIsStillHarmless(uint generic)
    {
        var rights = unchecked((FileSystemRights)(int)generic);

        Assert.Equal(DangerousPathAccess.None, ServicePathRights.Map(rights, isDirectory: true));
        Assert.Equal(DangerousPathAccess.None, ServicePathRights.Map(rights, isDirectory: false));
    }
}

/// <summary>
/// The real tree walk behind WS-53: what it lists is what the service trust decision covers.
/// </summary>
public sealed class WindowsPathMetadataSourceTreeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "winsight-tree-" + Guid.NewGuid().ToString("N"));
    private readonly string _outside = Path.Combine(Path.GetTempPath(), "winsight-tree-outside-" + Guid.NewGuid().ToString("N"));

    public WindowsPathMetadataSourceTreeTests()
    {
        Directory.CreateDirectory(Path.Combine(_root, "fr"));
        Directory.CreateDirectory(_outside);
        File.WriteAllText(Path.Combine(_root, "service.exe"), "x");
        File.WriteAllText(Path.Combine(_root, "fr", "satellite.resources.dll"), "x");
        File.WriteAllText(Path.Combine(_outside, "elsewhere.dll"), "x");
    }

    /// <summary>
    /// A hidden or system file is loaded by the loader like any other. Directory enumeration skips
    /// both by default, which would have left a planted hidden DLL outside the decision.
    /// </summary>
    [Fact]
    public void EnumerateTree_ListsHiddenAndSystemFilesAndNestedEntries()
    {
        var hidden = Path.Combine(_root, "version.dll");
        File.WriteAllText(hidden, "x");
        File.SetAttributes(hidden, FileAttributes.Hidden | FileAttributes.System);
        try
        {
            var entries = new WindowsPathMetadataSource().EnumerateTree(_root);

            Assert.Contains(hidden, entries, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(Path.Combine(_root, "fr"), entries, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(Path.Combine(_root, "fr", "satellite.resources.dll"), entries, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(Path.Combine(_root, "service.exe"), entries, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            File.SetAttributes(hidden, FileAttributes.Normal);
        }
    }

    /// <summary>
    /// A junction is listed, so the policy refuses it, but never followed: walking through it would
    /// inspect - and loop through - whatever it points at.
    /// </summary>
    [Fact]
    public void EnumerateTree_ListsAJunctionWithoutFollowingIt()
    {
        var junction = Path.Combine(_root, "link");
        var start = new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{_outside}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        };
        using (var mklink = System.Diagnostics.Process.Start(start)!)
        {
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }

        var entries = new WindowsPathMetadataSource().EnumerateTree(_root);

        Assert.Contains(junction, entries, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(entries, entry => entry.EndsWith("elsewhere.dll", StringComparison.OrdinalIgnoreCase));
        Assert.True(new WindowsPathMetadataSource().Read(junction).IsReparsePoint);
    }

    public void Dispose()
    {
        var junction = Path.Combine(_root, "link");
        if (Directory.Exists(junction)) Directory.Delete(junction);
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
        if (Directory.Exists(_outside)) Directory.Delete(_outside, recursive: true);
    }
}

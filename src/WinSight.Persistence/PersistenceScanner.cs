using WinSight.Core;

namespace WinSight.Persistence;

/// <summary>
/// KnockKnock-class scanner: sweeps every registered autostart surface, resolves each
/// item's on-disk executable, and attaches its Authenticode verdict. Read-only, it
/// reveals what persists; it never removes anything.
/// </summary>
public sealed class PersistenceScanner
{
    private readonly IReadOnlyList<IAutostartEnumerator> _enumerators;
    private readonly ISignatureVerifier _verifier;
    private readonly IAppExecutionAliasResolver _aliases;

    public PersistenceScanner(
        IReadOnlyList<IAutostartEnumerator>? enumerators = null,
        ISignatureVerifier? verifier = null,
        IAppExecutionAliasResolver? aliases = null)
    {
        _enumerators = enumerators ?? DefaultEnumerators();
        _verifier = verifier ?? new NativeSignatureVerifier();
        _aliases = aliases ?? new AppExecutionAliasResolver();
    }

    /// <summary>The autostart surfaces covered by a default scan (Phase 1).</summary>
    public static IReadOnlyList<IAutostartEnumerator> DefaultEnumerators() =>
        new IAutostartEnumerator[]
        {
            new RunKeyEnumerator(),
            new UserHiveEnumerator(),
            new ServiceEnumerator(),
            new WinlogonEnumerator(),
            new ScheduledTaskEnumerator(),
            new AppInitDllsEnumerator(),
            new ImageHijackEnumerator(),
            new ActiveSetupEnumerator(),
            new BootExecuteEnumerator(),
            new WmiSubscriptionEnumerator(),
            new StartupFolderEnumerator(),
            new LsaPackagesEnumerator(),
            new PrintMonitorEnumerator(),
            new NetshHelperEnumerator(),
            new ComHijackEnumerator(),
            new AppCertDllsEnumerator(),
            new TimeProviderEnumerator(),
            new ScreensaverEnumerator(),
            new SilentProcessExitEnumerator(),
            new CredentialProviderEnumerator(),
            new BrowserHelperObjectEnumerator(),
            new WindowsLoadRunEnumerator(),
            new PrintProviderEnumerator(),
            new RunOnceExEnumerator(),
            new SecurityProvidersEnumerator(),
            new JustInTimeDebuggerEnumerator(),
            new PowerShellProfileEnumerator(),
            new ProfilerInjectionEnumerator(),
            new LogonScriptEnumerator(),
            new CommandProcessorAutoRunEnumerator(),
            new GroupPolicyScriptEnumerator(),
            new OfficeAddinEnumerator(),
            new NetworkProviderEnumerator(),
            new MultimediaDriverEnumerator(),
            new SharedTaskSchedulerEnumerator(),
            new RemoteDesktopProgramEnumerator(),
        };

    /// <summary>
    /// Enumerates every autostart item across all surfaces, newest-surface-first in
    /// registration order. Enumerator failures are isolated per surface.
    /// </summary>
    public IReadOnlyList<AutostartEntry> Scan(CancellationToken cancellationToken = default) =>
        ScanWithCoverage(cancellationToken).Entries;

    /// <summary>
    /// The same scan, plus what it was not allowed to read.
    /// </summary>
    /// <remarks>
    /// Separate from <see cref="Scan"/> so every existing caller is unaffected, but this is the
    /// honest one. A scan that quietly returns fewer rows because Windows refused it is
    /// indistinguishable from a clean machine, and on a real desktop that difference was 210
    /// autostart items including one already flagged as suspicious.
    /// </remarks>
    public PersistenceScanResult ScanWithCoverage(CancellationToken cancellationToken = default)
    {
        // 1. Collect raw autostart records, isolating a failing surface. The token is
        //    checked between surfaces (each is a fast registry/WMI read) and drives the
        //    signature batch below, so a scan can be aborted promptly.
        var raws = new List<(RawAutostart Entry, string Source)>();
        var completeSources = new HashSet<string>(StringComparer.Ordinal);
        var partialSources = new Dictionary<string, IReadOnlyCollection<string>>(StringComparer.Ordinal);
        var unreadableLocations = 0;
        var unreadableSurfaces = new List<string>();
        foreach (var enumerator in _enumerators)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                foreach (var raw in enumerator.Enumerate())
                {
                    raws.Add((raw, enumerator.Surface));
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException
                                         or System.Security.SecurityException
                                         or IOException)
            {
                // Isolate a failing surface — the rest of the scan proceeds — but say so. A surface
                // that threw contributed nothing at all, which is the largest blind spot of the two
                // and used to be completely invisible.
                unreadableSurfaces.Add(enumerator.Surface);
                continue;
            }
            // Read after the enumeration is fully consumed, which is the contract on the member.
            if (enumerator.UnreadableLocations is var skipped and > 0)
            {
                unreadableLocations += skipped;
                unreadableSurfaces.Add(enumerator.Surface);
                if (enumerator.CanConfirmAbsence && enumerator.UnreadableScopes is { Count: > 0 } scopes)
                {
                    // Copied: the enumerator reuses its list on the next scan.
                    partialSources[enumerator.Surface] = scopes.ToArray();
                }
            }
            else if (enumerator.CanConfirmAbsence)
            {
                completeSources.Add(enumerator.Surface);
            }
        }
        // Multiple providers with the same source label cannot independently prove absence.
        var shared = _enumerators.GroupBy(e => e.Surface)
            .Where(group => group.Count() > 1).Select(group => group.Key).ToHashSet(StringComparer.Ordinal);
        completeSources.ExceptWith(shared);
        foreach (var surface in shared)
        {
            partialSources.Remove(surface);
        }

        // 2. Resolve each record's executable, then verify every distinct file through the
        //    in-process WinTrust/catalog verifier. No PowerShell child process or online
        //    revocation lookup is involved.
        var resolved = raws
            .Select(r => (Raw: r.Entry, r.Source, Resolution: CommandLine.ResolveExecutable(r.Entry.Command, r.Entry.Loader)))
            .Select(x => (x.Raw, x.Source, Alias: AliasOf(x.Resolution), x.Resolution))
            .Select(x => (x.Raw, x.Source, x.Alias, Resolution: x.Alias is { } alias ? alias.Target : x.Resolution))
            .ToList();
        var verdicts = _verifier.VerifyMany(
            resolved.Where(x => x.Resolution.ImagePath is not null)
                .Select(x => x.Resolution.ImagePath!).ToList(),
            cancellationToken);

        // 3. Assemble. Version resources are read once per distinct image: a report holds thousands
        //    of entries and a few hundred distinct files, so caching turns a per-entry read into a
        //    per-file one.
        var originalNames = new Dictionary<string, (AutomaticFileAccess.FileIdentity Identity, string? Name)>(
            StringComparer.OrdinalIgnoreCase);
        var results = new List<AutostartEntry>(resolved.Count);
        foreach (var (raw, source, alias, resolution) in resolved)
        {
            var image = resolution.ImagePath;
            var verdict = image is not null && verdicts.TryGetValue(image, out var v)
                ? v
                : SignatureVerdict.Missing;
            results.Add(new AutostartEntry(
                raw.Vector,
                raw.Name,
                raw.Location,
                raw.Command,
                image,
                resolution.ExpectedPath,
                resolution.Status,
                verdict,
                OriginalFileNameOf(resolution, originalNames))
            {
                Source = source,
                OverridesMachineClass = raw.OverridesMachineClass,
                UserServiceTemplate = raw.UserServiceTemplate,
                AppExecutionAlias = alias?.Path,
                NamesNoProgram = raw.Vector == AutostartVector.ActiveSetup
                    && resolution.Status == ImageResolutionStatus.Unresolved
                    && resolution.ExpectedPath is null
                    && CommandLine.IsSwitchOrBareName(raw.Command, raw.Loader),
            });
        }
        return new PersistenceScanResult(
            results,
            new PersistenceCoverage(unreadableLocations, unreadableSurfaces),
            completeSources)
        {
            PartialSources = partialSources,
        };
    }

    /// <summary>
    /// The program behind an app execution alias, when the command named one and it could be shown
    /// to belong to the package it claims (see <see cref="AppExecutionAliasResolver"/>).
    /// </summary>
    /// <remarks>
    /// Only a target that was there but could not be read as an ordinary file is tried: that is how
    /// the probe reports a reparse point. The program found is resolved like any command, so it is
    /// checked, and its signature verified, exactly as if the entry had named it.
    /// </remarks>
    private (string Path, ExecutableResolution Target)? AliasOf(ExecutableResolution resolution)
    {
        if (resolution is not { Status: ImageResolutionStatus.Unresolved, ExpectedPath: { } aliasPath }
            || _aliases.TargetOf(aliasPath) is not { } target)
        {
            return null;
        }
        var program = CommandLine.ResolveExecutable("\"" + target + "\"", LoaderContext.Native);
        return program.Status == ImageResolutionStatus.Present ? (aliasPath, program) : null;
    }

    /// <summary>
    /// The name the vendor compiled into an image, or null when there is none to read.
    /// </summary>
    /// <remarks>
    /// Read here rather than in the triage rule, because this is already the step that touches
    /// every resolved file and the rule itself runs repeatedly while a report is assembled and must
    /// perform no I/O. Any failure yields null: an unreadable version resource is not evidence of
    /// anything, and the file-name path still applies.
    ///
    /// <b>Only from the file the resolution found, through a handle (RA-02).</b> This used
    /// <c>FileVersionInfo.GetVersionInfo(path)</c>: a second open by name, after the resolution had
    /// let go of the file, outside the automatic-read guard. It read whatever the path named by then,
    /// so a file swapped in during the scan lent this entry its name, and on a cloud-only file it
    /// asked the provider to download it. It also answered with the language file's name
    /// (<c>PowerShell.EXE.MUI</c>), which hid every genuine interpreter from the triage (WS-74).
    /// </remarks>
    private static string? OriginalFileNameOf(
        ExecutableResolution resolution,
        Dictionary<string, (AutomaticFileAccess.FileIdentity Identity, string? Name)> cache)
    {
        if (resolution.ImagePath is not { } image || resolution.Identity is not { } identity)
        {
            return null;
        }
        if (cache.TryGetValue(image, out var cached) && cached.Identity == identity)
        {
            return cached.Name;
        }
        var name = ReadOriginalFileName(image, identity);
        cache[image] = (identity, name);
        return name;
    }

    private static string? ReadOriginalFileName(string image, AutomaticFileAccess.FileIdentity identity)
    {
        try
        {
            using var lease = AutomaticFileAccess.TryAcquire(image);
            return lease is not null && lease.Identity == identity
                ? VersionResource.ReadOriginalFileName(lease)
                : null;
        }
        catch (Exception ex) when (ex is IOException
                                     or UnauthorizedAccessException
                                     or System.Security.SecurityException
                                     or ArgumentException)
        {
            return null;
        }
    }
}

/// <summary>What a scan was not allowed to read, so "no findings" can be told apart from
/// "not allowed to look".</summary>
/// <param name="UnreadableLocations">
/// Individual definitions skipped — a task file, a key — that the scan could not open.
/// </param>
/// <param name="UnreadableSurfaces">
/// The surfaces those came from, plus any surface that failed outright and contributed nothing.
/// </param>
public sealed record PersistenceCoverage(
    int UnreadableLocations,
    IReadOnlyList<string> UnreadableSurfaces)
{
    /// <summary>A scan that saw everything it looked for.</summary>
    public static readonly PersistenceCoverage Complete = new(0, Array.Empty<string>());

    /// <summary>True when something was skipped, whatever the reason.</summary>
    public bool IsPartial => UnreadableLocations > 0 || UnreadableSurfaces.Count > 0;
}

/// <summary>A scan and the honest account of its own coverage.</summary>
public sealed record PersistenceScanResult(
    IReadOnlyList<AutostartEntry> Entries,
    PersistenceCoverage Coverage,
    IReadOnlySet<string>? CompleteSources = null)
{
    /// <summary>
    /// Sources that were partly unreadable but attributed every gap to a location scope. Absence is
    /// confirmed for their identities outside those scopes only.
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyCollection<string>>? PartialSources { get; init; }

    /// <summary>Whether this scan proves an identity of this source and location is gone.</summary>
    internal bool ConfirmsAbsence(string source, string location)
    {
        if (CompleteSources?.Contains(source) == true)
        {
            return true;
        }
        return PartialSources is not null
            && PartialSources.TryGetValue(source, out var scopes)
            && !scopes.Any(scope => PersistenceCoverageMap.ScopeCovers(scope, location));
    }
}

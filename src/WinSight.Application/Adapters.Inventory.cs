using WinSight.Browser;
using WinSight.Certificates;
using WinSight.Core;
using WinSight.Reporting;

namespace WinSight.Application;

public static partial class Adapters
{
    public static ToolReport Certificates(bool flaggedOnly, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var acquisition = new CertStoreAuditor().SnapshotWithCoverage();
        var certs = acquisition.Items;
        var b = new ToolReport.Builder("certificates");
        foreach (var c in certs.Where(c => !flaggedOnly || c.Notable)
                     .OrderByDescending(c => c.Notable)
                     .ThenBy(c => c.Subject, StringComparer.OrdinalIgnoreCase))
        {
            b.Add(
                c.Notable ? Severity.Notable : Severity.Info,
                $"{c.Store}, {c.Subject}",
                c.Notable ? string.Join("; ", c.Risks) : $"{c.SignatureAlgorithm}, {c.KeyBits}-bit",
                new Dictionary<string, string?>
                {
                    ["store"] = c.Store,
                    ["subject"] = c.Subject,
                    ["issuer"] = c.Issuer,
                    ["thumbprint"] = c.Thumbprint,
                    ["signatureAlgorithm"] = c.SignatureAlgorithm,
                    ["keyBits"] = c.KeyBits.ToString(),
                    ["isRsa"] = c.IsRsa.ToString(),
                    ["hasPrivateKey"] = c.HasPrivateKey.ToString(),
                    ["isSelfSigned"] = c.IsSelfSigned.ToString(),
                    ["notAfter"] = c.NotAfter.ToString("o"),
                    ["role"] = c.Role.ToString(),
                    // What the dashboard needs to say why, in the operator's language, without
                    // re-deriving it: the user-only fact has no other field to be read from.
                    ["userInstalled"] = c.IsUserInstalled ? "true" : null,
                    ["risks"] = c.Risks.Count > 0 ? string.Join("; ", c.Risks) : null,
                });
        }
        AddCoverageFinding(b, acquisition);
        var roots = certs.Count(c => c.Role == CertificateTrustRole.Root);
        var publishers = certs.Count(c => c.Role == CertificateTrustRole.TrustedPublisher);
        var distrusted = certs.Count(c => c.Role == CertificateTrustRole.Disallowed);
        return b.Build($"{roots} trusted root(s), {publishers} trusted publisher(s), {distrusted} distrusted, "
            + $"{certs.Count(c => c.Notable)} flagged{CoverageSuffix(acquisition)}");
    }

    public static ToolReport Extensions(bool flaggedOnly, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Extensions(new ExtensionScanner().SnapshotWithCoverage(), flaggedOnly);
    }

    internal static ToolReport Extensions(AcquisitionSnapshot<BrowserExtension> acquisition, bool flaggedOnly)
    {
        var extensions = acquisition.Items;
        var b = new ToolReport.Builder("extensions");
        foreach (var e in extensions.Where(e => !flaggedOnly || e.Notable)
                     .OrderByDescending(e => e.Notable)
                     .ThenBy(e => e.Browser, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase))
        {
            var perms = string.Join(", ", e.Permissions.Concat(e.HostPermissions));
            b.Add(
                e.Notable ? Severity.Notable : Severity.Info,
                $"{e.Browser}/{e.Name}",
                ExtensionOrigin(e) + (perms.Length > 0 ? perms : "(no declared permissions)"),
                new Dictionary<string, string?>
                {
                    ["browser"] = e.Browser,
                    ["id"] = e.Id,
                    ["name"] = e.Name,
                    ["version"] = e.Version,
                    ["permissions"] = string.Join(" ", e.Permissions),
                    ["hostPermissions"] = string.Join(" ", e.HostPermissions),
                    ["highRisk"] = e.HighRisk.ToString(),
                    ["fromStore"] = e.FromStore.ToString(),
                    ["location"] = e.Location.ToString(),
                    ["unsigned"] = e.Unsigned.ToString(),
                    ["path"] = e.Path,
                });
        }
        AddCoverageFinding(b, acquisition);
        var sideloaded = extensions.Count(e => e.Location == ExtensionLocation.Sideloaded);
        var unsigned = extensions.Count(e => e.Unsigned);
        var broad = extensions.Count(e => e.HighRisk);
        var broadFromStore = extensions.Count(e => e.HighRisk && e.FromStore);
        return b.Build($"{extensions.Count} extension(s), {broad} with broad reach"
            + (broad > 0 ? $" ({broadFromStore} from a store)" : "") + ", "
            + $"{extensions.Count(e => e.LoadedFromFolder) - sideloaded} loaded from a folder"
            + (sideloaded > 0 ? $", {sideloaded} placed by another program" : "")
            + (unsigned > 0 ? $", {unsigned} unsigned" : "")
            + CoverageSuffix(acquisition));
    }

    /// <summary>Why an extension that was not installed from a store is there, before its permissions.</summary>
    private static string ExtensionOrigin(BrowserExtension extension) =>
        extension.Location switch
        {
            ExtensionLocation.Temporary => "loaded for this session from about:debugging, without a signature; ",
            ExtensionLocation.Sideloaded => "placed outside the profile by another program; ",
            ExtensionLocation.Profile when extension.Unsigned => "its signature is missing or broken; ",
            ExtensionLocation.Profile when extension.HighRisk && !extension.FromStore => "broad reach, not from a browser store; ",
            ExtensionLocation.Profile when extension.HighRisk => "broad reach, installed from a browser store; ",
            ExtensionLocation.Profile => "",
            _ => $"loaded from a folder ({extension.Location}), not installed; ",
        };
}

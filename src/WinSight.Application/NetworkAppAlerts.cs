using System.Globalization;

using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>The journal entries for applications that used the network for the first time.</summary>
public static class NetworkAppAlerts
{
    public const string Source = "Network";
    public const string NewSigned = "NewSignedApp";
    public const string NewPackage = "NewStoreApp";
    public const string NewUnsigned = "NewUnsignedApp";
    public const string NewUnverified = "NewUnverifiedApp";
    public const string NotListed = "NewAppsNotListed";
    public const string Learned = "NetworkAppsLearned";

    /// <summary>One look never writes more than this, so that it cannot fill the journal.</summary>
    internal const int MaxListed = 20;

    /// <summary>One entry per application, then one that counts the rest.</summary>
    public static IReadOnlyList<SecurityAlert> Compose(NetworkAppNews news, DateTimeOffset when)
    {
        ArgumentNullException.ThrowIfNull(news);
        if (news.Learned is { } learned)
        {
            return [Entry(Learned, learned.ToString(CultureInfo.InvariantCulture))];
        }
        var entries = news.Apps.Take(MaxListed).Select(app => Entry(KindOf(app.Trust), Detail(app))).ToList();
        if (news.Apps.Count > MaxListed)
        {
            entries.Add(Entry(NotListed, (news.Apps.Count - MaxListed).ToString(CultureInfo.InvariantCulture)));
        }
        return entries;

        SecurityAlert Entry(string kind, string detail) => new(when, Source, kind, detail);
    }

    /// <summary>
    /// A signed application starting to use the network is ordinary. An unsigned one is worth a look.
    /// </summary>
    internal static Severity SeverityOf(string kind) => kind switch
    {
        NewUnsigned => Severity.Notable,
        NewUnverified or NotListed => Severity.Unverified,
        _ => Severity.Info,
    };

    /// <summary>The sentence of an entry, for the CLI, JSON and MCP. The journal keeps only the facts.</summary>
    internal static string Sentence(SecurityAlert alert) => alert.Kind switch
    {
        Learned => $"{alert.Detail} application(s) that already used the network were learned without being checked as new",
        NotListed => $"{alert.Detail} more new application(s) used the network at the same time; see `winsight usage`",
        NewUnverified => $"first network use: {alert.Detail} (its file is gone or could not be checked)",
        _ => $"first network use: {alert.Detail}",
    };

    private static string KindOf(NetworkAppTrust trust) => trust switch
    {
        NetworkAppTrust.Signed => NewSigned,
        NetworkAppTrust.Package => NewPackage,
        NetworkAppTrust.Unsigned => NewUnsigned,
        _ => NewUnverified,
    };

    private static string Detail(NetworkApp app) =>
        string.IsNullOrWhiteSpace(app.Signer) ? app.App : $"{app.App}  [{app.Signer}]";
}

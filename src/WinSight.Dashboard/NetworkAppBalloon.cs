using System.IO;

using WinSight.Application;
using WinSight.Core;
using WinSight.Reporting;

namespace WinSight.Dashboard;

/// <summary>The one notification for what a look at the network history found.</summary>
internal sealed record NetworkAppBalloon(string Title, string Body, bool Warn)
{
    /// <summary>Names enough to recognise an update, and short enough for Windows to show.</summary>
    private const int MaxNames = 3;

    public static NetworkAppBalloon Compose(
        NetworkAppNews news, LocalizationManager text, Func<string, string?> packageName)
    {
        if (news.Learned is { } learned)
        {
            return new(
                text["NetworkAppsLearnedTitle"], text.Format($"Alert{NetworkAppAlerts.Learned}", learned), Warn: false);
        }
        var lines = news.Apps
            .Take(MaxNames)
            .Select(app => $"{Label(app, packageName)} - {text[$"NetworkAppTrust{app.Trust}"]}")
            .ToList();
        if (news.Apps.Count > MaxNames)
        {
            lines.Add(text.Format("NetworkAppsMore", news.Apps.Count - MaxNames));
        }
        return new(
            text["NetworkAppsTitle"],
            string.Join(Environment.NewLine, lines),
            news.Apps.Any(app => app.Trust == NetworkAppTrust.Unsigned));
    }

    private static string Label(NetworkApp app, Func<string, string?> packageName) => UntrustedDisplayText.Neutralize(
        app.Trust == NetworkAppTrust.Package
            ? AvPresenter.Label(app.App, packageName(app.App))
            : Path.GetFileName(app.App));
}

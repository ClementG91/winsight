using Microsoft.Win32;

using WinSight.Persistence;

namespace WinSight.Application;

/// <summary>What Windows will do with WinSight at the next sign-in.</summary>
public enum SignInStartupState
{
    /// <summary>Nothing is registered.</summary>
    Off,

    /// <summary>This installation starts in the notification area.</summary>
    On,

    /// <summary>Registered, but turned off in Task Manager or Windows Settings, which wins.</summary>
    DisabledByWindows,

    /// <summary>The name is used by another command: another WinSight folder, or something else.</summary>
    OtherCommand,

    /// <summary>The registration could not be read.</summary>
    Unknown,
}

/// <summary>
/// Starts the dashboard at sign-in through the current user's Run key. Off until the user asks.
/// </summary>
/// <remarks>
/// Windows keeps a separate record of the startup items the user turned off in Task Manager. WinSight
/// reads it and never writes it: a choice made there is not WinSight's to undo.
/// </remarks>
public sealed class SignInStartup
{
    public const string ValueName = "WinSight";
    public const string BackgroundArgument = "--background";

    private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string ApprovedKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string GuardianLocation = $@"HKCU\{RunKey} [Registry64]";

    private readonly RegistryKey _root;

    /// <param name="executablePath">The dashboard executable to start.</param>
    /// <param name="root">The current user's hive; tests pass a private key.</param>
    public SignInStartup(string executablePath, RegistryKey? root = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        // Quoted: an unquoted path with a space makes Windows try "C:\Program.exe" first.
        Command = $"\"{executablePath}\" {BackgroundArgument}";
        _root = root ?? Registry.CurrentUser;
    }

    /// <summary>The exact command this installation registers.</summary>
    public string Command { get; }

    public SignInStartupState Read()
    {
        try
        {
            using var run = _root.OpenSubKey(RunKey);
            var registered = run?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (registered is null)
            {
                return SignInStartupState.Off;
            }
            if (!IsOwnCommand(registered as string))
            {
                return SignInStartupState.OtherCommand;
            }
            using var approved = _root.OpenSubKey(ApprovedKey);
            // The first byte is the state: odd means the user turned the item off.
            return approved?.GetValue(ValueName) is byte[] { Length: > 0 } state && (state[0] & 1) == 1
                ? SignInStartupState.DisabledByWindows
                : SignInStartupState.On;
        }
        catch (Exception ex) when (IsRefusal(ex))
        {
            return SignInStartupState.Unknown;
        }
    }

    /// <summary>Registers this installation, replacing any other command under the same name.</summary>
    /// <returns>False when Windows refused. <see cref="Read"/> still says whether it will start.</returns>
    public bool TryEnable()
    {
        try
        {
            using var run = _root.CreateSubKey(RunKey);
            run.SetValue(ValueName, Command, RegistryValueKind.String);
            return true;
        }
        catch (Exception ex) when (IsRefusal(ex))
        {
            return false;
        }
    }

    /// <summary>Removes the registration only when it is this installation's own.</summary>
    /// <returns>True when nothing of this installation is registered any more.</returns>
    public bool TryDisable()
    {
        try
        {
            using var run = _root.OpenSubKey(RunKey, writable: true);
            var registered = run?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (run is null || registered is null)
            {
                return true;
            }
            if (!IsOwnCommand(registered as string))
            {
                return false;
            }
            run.DeleteValue(ValueName, throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex) when (IsRefusal(ex))
        {
            return false;
        }
    }

    /// <summary>
    /// Whether a Guardian arrival is this registration and nothing else. Any other command under the same
    /// name, or the same command anywhere else, is a normal arrival.
    /// </summary>
    public bool IsOwnEntry(AutostartEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return entry.Vector == AutostartVector.RunKey
            && string.Equals(entry.Name, ValueName, StringComparison.OrdinalIgnoreCase)
            && string.Equals(entry.Location, GuardianLocation, StringComparison.OrdinalIgnoreCase)
            && IsOwnCommand(entry.Command);
    }

    private bool IsOwnCommand(string? command) =>
        string.Equals(command, Command, StringComparison.OrdinalIgnoreCase);

    private static bool IsRefusal(Exception ex) =>
        ex is UnauthorizedAccessException or System.Security.SecurityException or IOException;
}

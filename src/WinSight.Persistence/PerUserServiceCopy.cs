using Microsoft.Win32;

namespace WinSight.Persistence;

/// <summary>What a service key holds, as far as telling a per-user copy from any other service needs.</summary>
internal sealed record ServiceDefinition(
    int Type, int Start, string RawImagePath, string ImagePath,
    IReadOnlyCollection<string> Values, IReadOnlyCollection<string> SubKeys)
{
    /// <summary>The definition under <paramref name="key"/>, or null when it is not a complete service.</summary>
    internal static ServiceDefinition? Read(RegistryKey? key) =>
        key?.GetValue("Type") is int type && key.GetValue("Start") is int start
            && key.GetValue("ImagePath") is string image
            && key.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string raw
            ? new ServiceDefinition(type, start, raw, image, key.GetValueNames(), key.GetSubKeyNames())
            : null;
}

/// <summary>
/// Recognises the copy of a per-user service that Windows makes at each sign-in, such as
/// <c>cbdhsvc_a2ba2</c> for <c>cbdhsvc</c>.
/// </summary>
/// <remarks>
/// The number changes at each sign-in, so Guardian announced every copy as a new service. The name alone
/// proves nothing, since anyone who can create a service can imitate it: a copy counts as its template only
/// when it carries Windows' own mark, runs the same command, and holds nothing but the values Windows writes.
/// All 24 copies on Windows 11 build 26300 hold exactly those. Anything else keeps its own identity.
/// </remarks>
internal static class PerUserServiceCopy
{
    private const int UserService = 0x40;         // SERVICE_USER_SERVICE
    private const int UserServiceInstance = 0x80; // SERVICE_USERSERVICE_INSTANCE
    private const int MaxSuffix = 16;             // a 64-bit sign-in number, in hexadecimal

    // Not among them, because each could make a copy run something else: ServiceDll, FailureCommand, Environment.
    private static readonly HashSet<string> WindowsValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "Description", "DisplayName", "ErrorControl", "FailureActions", "ImagePath", "Start", "Type",
    };

    // Not Parameters: a copy has none, and a ServiceDll there would be its own.
    private static readonly HashSet<string> WindowsSubKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "Security", "TriggerInfo",
    };

    /// <summary>The template <paramref name="name"/> is a plain copy of, or null for any other service.</summary>
    internal static string? TemplateOf(
        string name, ServiceDefinition copy, Func<string, ServiceDefinition?> find)
    {
        var separator = name.LastIndexOf('_');
        if (separator <= 0 || !IsSignInNumber(name[(separator + 1)..])
            || (copy.Type & (UserService | UserServiceInstance)) != (UserService | UserServiceInstance)
            || !copy.Values.All(WindowsValues.Contains)
            || !copy.SubKeys.All(WindowsSubKeys.Contains))
        {
            return null;
        }
        var templateName = name[..separator];
        // Windows expands the template's command into the copy, so the copy is compared as it is stored.
        return find(templateName) is { } template
            && template.Type == (copy.Type & ~UserServiceInstance)
            && template.Start == copy.Start
            && string.Equals(template.ImagePath, copy.RawImagePath, StringComparison.OrdinalIgnoreCase)
                ? templateName
                : null;
    }

    private static bool IsSignInNumber(string suffix) =>
        suffix.Length is > 0 and <= MaxSuffix && suffix.All(char.IsAsciiHexDigitLower);
}

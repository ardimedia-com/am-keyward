using System.Security.Claims;
using Am.Keyward.Core.Application;

namespace Am.Keyward.Ui.Blazor;

/// <summary>The parts of the embedded UI: the start page, the four for everyday work, and the management pages.</summary>
public enum KeywardSection
{
    Start,
    Vaults,
    Applications,
    AgentTokens,
    Audit,
    Groups,
    BreakGlass,
    EmergencyCopy,
    DefaultEnvironments,
}

/// <summary>
/// A page of the HOST that belongs to Keyward's administration (e.g. its set-up status page), offered on the start page and
/// in the section menu beside Keyward's own management pages — so the host needs one menu entry for Keyward, not several.
/// </summary>
/// <param name="Title">The label, evaluated per render so a host with several languages can localize it.</param>
/// <param name="Href">The host's page.</param>
/// <param name="Icon">A <see cref="KeywardIcon"/> name.</param>
/// <param name="Visible">Who sees the link; null = every signed-in user. Navigation only, never authorization.</param>
public sealed record KeywardHostLink(Func<string> Title, string Href, string Icon = "settings", Func<ClaimsPrincipal, bool>? Visible = null);

/// <summary>Route, icon and label of each section — the one place the start page and the section menu take them from.</summary>
internal static class KeywardSections
{
    /// <summary>The sections for everyday work, in display order.</summary>
    public static readonly IReadOnlyList<KeywardSection> Work =
        [KeywardSection.Vaults, KeywardSection.Applications, KeywardSection.AgentTokens, KeywardSection.Audit];

    /// <summary>The management pages, in display order.</summary>
    public static readonly IReadOnlyList<KeywardSection> Management =
        [KeywardSection.Groups, KeywardSection.BreakGlass, KeywardSection.EmergencyCopy, KeywardSection.DefaultEnvironments];

    public static string Route(this KeywardSection section) => section switch
    {
        KeywardSection.Vaults => KeywardRoutes.Vaults,
        KeywardSection.Applications => KeywardRoutes.Applications,
        KeywardSection.AgentTokens => KeywardRoutes.AgentTokens,
        KeywardSection.Audit => KeywardRoutes.Audit,
        KeywardSection.Groups => KeywardRoutes.Groups,
        KeywardSection.BreakGlass => KeywardRoutes.BreakGlass,
        KeywardSection.EmergencyCopy => KeywardRoutes.EmergencyCopy,
        KeywardSection.DefaultEnvironments => KeywardRoutes.DefaultEnvironments,
        _ => KeywardRoutes.Start,
    };

    public static string Icon(this KeywardSection section) => section switch
    {
        KeywardSection.Vaults => "lock",
        KeywardSection.Applications => "package",
        KeywardSection.AgentTokens => "bot",
        KeywardSection.Audit => "scroll-text",
        KeywardSection.Groups => "users-round",
        KeywardSection.BreakGlass => "shield",
        KeywardSection.EmergencyCopy => "hard-drive",
        KeywardSection.DefaultEnvironments => "layers",
        _ => "house",
    };

    /// <summary>Resource key of the label.</summary>
    public static string LabelKey(this KeywardSection section) => section switch
    {
        KeywardSection.Vaults => "Nav.Vaults",
        KeywardSection.Applications => "Nav.Applications",
        KeywardSection.AgentTokens => "Nav.AgentTokens",
        KeywardSection.Audit => "Nav.Audit",
        KeywardSection.Groups => "Nav.Groups",
        KeywardSection.BreakGlass => "Nav.BreakGlass",
        KeywardSection.EmergencyCopy => "Nav.EmergencyCopy",
        KeywardSection.DefaultEnvironments => "Nav.DefaultEnvs",
        _ => "Nav.Home",
    };

    /// <summary>
    /// Whether a section is worth offering to someone with these rights: a page that would only say «administrators only»
    /// is not. The page and its services check the rights again.
    /// </summary>
    public static bool IsFor(this KeywardSection section, KeywardUserRoles roles) => section switch
    {
        KeywardSection.BreakGlass => roles.IsSystemAdmin,
        KeywardSection.EmergencyCopy or KeywardSection.DefaultEnvironments => roles.IsTenantAdmin,
        _ => true,
    };
}

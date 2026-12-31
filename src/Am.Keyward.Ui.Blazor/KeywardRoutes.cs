namespace Am.Keyward.Ui.Blazor;

/// <summary>
/// Canonical route paths for the embedded Keyward feature pages. All live under the <see cref="Prefix"/>
/// namespace so they cannot collide with a host app's own routes. Use these constants for links and
/// navigation instead of hardcoding strings. NOTE: Blazor's <c>@page</c> directive needs a literal, so the
/// route literals in the page files must be kept in sync with these constants (they share the prefix).
/// </summary>
public static class KeywardRoutes
{
    /// <summary>The route namespace every Keyward page sits under (mirrors the API's <c>/keyward</c> and the asset path).</summary>
    public const string Prefix = "/amkeyward";

    /// <summary>
    /// The start page (decision T3519 A): a tile per section, what was used last, what runs out soon. The one address a host
    /// needs in its menu — every other section is one click from here and two from any other page.
    /// </summary>
    public const string Start = Prefix;

    /// <summary>The vaults page: personal and team vaults side by side, each marked by its owner (decision T13 A).</summary>
    public const string Vaults = Prefix + "/vaults";

    /// <summary>Former page of the personal vaults; forwards to <see cref="Vaults"/> so old links keep working.</summary>
    [Obsolete("Personal and team vaults share one page since 2026-10-02 (T13 A). Use Vaults.")]
    public const string PersonalVaults = Prefix + "/vaults/personal";

    /// <summary>Former page of the team vaults; forwards to <see cref="Vaults"/> so old links keep working.</summary>
    [Obsolete("Personal and team vaults share one page since 2026-10-02 (T13 A). Use Vaults.")]
    public const string TeamVaults = Prefix + "/vaults/team";

    /// <summary>Short, shareable deep link to a single vault item: <c>/amkeyward/e/{base62-public-id}</c>. The
    /// <see cref="EntryLink"/> page resolves it and forwards to the right vault page with the item opened.</summary>
    public const string EntryLink = Am.Keyward.Contracts.KeywardApiDefaults.EntryLinkPath;

    /// <summary>Builds the deep-link path for an item's Base62 public id (see <see cref="EntryLink"/>).</summary>
    public static string EntryLinkFor(string publicIdCode) => $"{EntryLink}/{publicIdCode}";

    /// <summary>Query-parameter name the vault pages read to open an item by its Base62 public id.</summary>
    public const string ItemQueryParam = "item";
    // Software side, consolidated 2026-07-21: applications, their per-environment data (secrets) and client
    // tokens all live under Applications now — the former /secrets and /tokens routes were removed.
    public const string Applications = Prefix + "/applications";
    public const string Groups = Prefix + "/groups";
    public const string DefaultEnvironments = Prefix + "/default-environments";
    public const string BreakGlass = Prefix + "/breakglass";

    /// <summary>
    /// The audit view (T2350): who opened, showed, copied or changed what. Deep links: <c>?item={id}</c> («who opened this
    /// entry»), <c>?vault={id}</c>, <c>?person={userId}</c> (tenant admins), <c>?scope=tenant|personal</c>.
    /// </summary>
    public const string Audit = Prefix + "/audit";

    /// <summary>The audit view of one vault entry («who opened this entry?»).</summary>
    public static string AuditForItem(Guid itemId) => $"{Audit}?item={itemId:D}";

    /// <summary>The audit view of one vault.</summary>
    public static string AuditForVault(Guid vaultId) => $"{Audit}?vault={vaultId:D}";

    /// <summary>
    /// The emergency copy (T2352): tenant admins download every team vault and the application values as a KDBX 4 file
    /// under a passphrase of its own, and set the passphrase of the nightly copy.
    /// </summary>
    public const string EmergencyCopy = Prefix + "/emergency-copy";

    /// <summary>The signed-in user's own agent tokens (AI assistants acting on their behalf).</summary>
    public const string AgentTokens = Am.Keyward.Contracts.KeywardApiDefaults.AgentTokensPath;
}

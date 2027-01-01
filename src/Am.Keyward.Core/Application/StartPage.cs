using Am.Keyward.Core.Domain;

namespace Am.Keyward.Core.Application;

/// <summary>
/// What a signed-in user may do in the current tenant, as far as the navigation needs it: which sections to offer. For the
/// UI only — every page and service checks the rights again.
/// </summary>
public sealed record KeywardUserRoles(bool IsSystemAdmin, bool IsTenantAdmin, bool CanManageApplications);

/// <summary>What a <see cref="RecentEntry"/> is.</summary>
public enum RecentEntryKind
{
    /// <summary>A vault entry; <see cref="RecentEntry.Container"/> is its vault, <see cref="RecentEntry.PublicId"/> its link.</summary>
    VaultItem,

    /// <summary>An application's key; <see cref="RecentEntry.Container"/> is the application.</summary>
    ApplicationKey,
}

/// <summary>Something the user opened, copied or changed lately. Never carries a value.</summary>
public sealed record RecentEntry(
    RecentEntryKind Kind,
    string Name,
    string Container,
    DateTimeOffset UsedAt,
    ItemType? ItemType = null,
    Guid? PublicId = null,
    Guid? ApplicationId = null,
    Guid? VaultId = null);

/// <summary>What an <see cref="AttentionEntry"/> is about.</summary>
public enum AttentionKind
{
    /// <summary>One of the user's own AI-agent tokens runs out.</summary>
    AgentToken,

    /// <summary>An application's client token runs out.</summary>
    AppToken,

    /// <summary>An application's value should be renewed (its advisory rotation date is near or has passed).</summary>
    SecretValue,
}

/// <summary>
/// Something that runs out soon. <see cref="DueAt"/> of an overdue value lies in the past — it still works, so it stays
/// listed until it is renewed; an expired token no longer works and is not listed.
/// </summary>
public sealed record AttentionEntry(
    AttentionKind Kind,
    string Name,
    DateTimeOffset DueAt,
    Guid? ApplicationId = null,
    string? Application = null,
    string? Environment = null);

/// <summary>The numbers on the start page's tiles and its two lists.</summary>
public sealed record StartPageData(
    int VaultCount,
    int EntryCount,
    int ApplicationCount,
    int AgentTokenCount,
    IReadOnlyList<RecentEntry> Recent,
    IReadOnlyList<AttentionEntry> Attention);

/// <summary>
/// The start page of the embedded UI (decision T3519 A): how much there is, what the user used last and what runs out
/// soon. Reads names and dates only; nothing is decrypted, nothing is audited.
/// </summary>
public interface IStartPageService
{
    /// <summary>Upper bound of <see cref="StartPageData.Recent"/>.</summary>
    const int MaxRecent = 8;

    /// <summary>How far ahead <see cref="StartPageData.Attention"/> looks — the same window as the expiry notices.</summary>
    const int AttentionDays = ExpiryNoticePolicy.WindowDays;

    Task<KeywardUserRoles> GetRolesAsync(Guid userId, Guid tenantId, CancellationToken ct = default);

    /// <summary>
    /// The start page for <paramref name="userId"/>: only vaults the user can read, and an application's keys, values and
    /// tokens only for who may manage applications.
    /// </summary>
    Task<StartPageData> GetAsync(Guid userId, Guid tenantId, CancellationToken ct = default);
}

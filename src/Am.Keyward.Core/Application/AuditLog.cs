using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Domain;

namespace Am.Keyward.Core.Application;

/// <summary>
/// What part of the audit trail a query reads (decision T2350 A+). Every scope reads exactly ONE audit chain — the
/// tenant's or the personal one — so results page by the chain's sequence number.
/// </summary>
public enum AuditViewScope
{
    /// <summary>What the caller did in the current tenant (every signed-in user).</summary>
    Own,

    /// <summary>What happened in the caller's personal vaults (the personal chain, the caller's own entries only).</summary>
    Personal,

    /// <summary>The tenant's whole trail — tenant admins and system admins.</summary>
    Tenant,

    /// <summary>One vault and its entries (<see cref="AuditQuery.ScopeId"/> = vault id) — Manage on the vault, its owner, or a tenant admin.</summary>
    Vault,

    /// <summary>«Who opened this entry?» (<see cref="AuditQuery.ScopeId"/> = item id) — same rights as <see cref="Vault"/>.</summary>
    Item,

    /// <summary>«What did this person open?» (<see cref="AuditQuery.ScopeId"/> = user id) — tenant admins and system admins.</summary>
    Person,
}

/// <summary>A coarse filter over resource types, so a reader need not know the internal type names.</summary>
public enum AuditResourceCategory
{
    Vaults,
    Applications,
    Agents,
    Administration,
}

/// <summary>
/// One audit query. <see cref="Before"/> continues a page: pass <see cref="AuditPage.NextBefore"/> to read older entries.
/// <see cref="Take"/> is capped at <see cref="MaxTake"/>.
/// </summary>
public sealed record AuditQuery(
    AuditViewScope Scope,
    Guid? ScopeId = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    AuditAction? Action = null,
    ActorKind? ActorKind = null,
    AuditResourceCategory? Category = null,
    long? Before = null,
    int Take = 100)
{
    /// <summary>The largest page a single query returns (the CSV export pages through the whole result).</summary>
    public const int MaxTake = 500;
}

/// <summary>
/// One audit entry as a reader sees it, with names resolved. <see cref="ActorName"/> is the actor's display name from the
/// crypto-shredding directory, or empty when <see cref="ActorErased"/> (DSGVO erasure) or unattributed. A null
/// <see cref="ResourceName"/> means the resource no longer exists (deleted, or moved to another vault under a new id).
/// <see cref="Reason"/> is free text — untrusted, show it as plain text only; for <see cref="AuditAction.Show"/> and
/// <see cref="AuditAction.Copy"/> it names the field.
/// </summary>
public sealed record AuditEntryView(
    bool PersonalChain,
    long Sequence,
    DateTimeOffset OccurredAt,
    AuditAction Action,
    string ResourceType,
    Guid? ResourceId,
    string? ResourceName,
    string? ContainerName,
    ActorKind? ActorKind,
    string ActorName,
    bool ActorErased,
    Guid? ActorTokenId,
    string? ActorTokenName,
    string? Reason);

/// <summary>A page of entries, newest first. <see cref="NextBefore"/> is null when there are no older ones.</summary>
public sealed record AuditPage(IReadOnlyList<AuditEntryView> Entries, long? NextBefore);

/// <summary>A vault the caller may read the trail of (owner of a personal vault, Manage on a team vault, or tenant admin).</summary>
public sealed record AuditVaultOption(Guid VaultId, string Name, bool IsPersonal);

/// <summary>A tenant member, for the «what did this person open» filter.</summary>
public sealed record AuditPersonOption(Guid UserId, string DisplayName);

/// <summary>
/// What the caller may see in the audit view («rights by role»): every user sees their own actions and personal vaults;
/// vault managers additionally their vaults and entries; tenant admins and system admins the whole tenant, people,
/// and the chain verification.
/// </summary>
public sealed record AuditAccess(
    bool IsTenantAdmin,
    bool IsSystemAdmin,
    IReadOnlyList<AuditVaultOption> Vaults)
{
    /// <summary>Whether the caller may read the trail of <paramref name="vaultId"/> (and of its entries).</summary>
    public bool CanViewVault(Guid vaultId) => Vaults.Any(v => v.VaultId == vaultId);
}

/// <summary>
/// The audit view (decision T2350 A+): reads the tamper-evident audit chains with names resolved, filtered and paged,
/// verifies a chain and exports a filtered result as CSV. Every method re-checks the caller's rights; nothing here
/// decrypts a secret. Reading the trail is not itself audited, an export is (<c>AuditExport</c>).
/// </summary>
public interface IAuditViewService
{
    /// <summary>What the caller may see in the current tenant.</summary>
    Task<AuditAccess> GetAccessAsync(Guid userId, Guid tenantId, CancellationToken ct = default);

    /// <summary>One page of entries, newest first. <see cref="UnauthorizedAccessException"/> when the scope is not the caller's.</summary>
    Task<AuditPage> QueryAsync(Guid userId, Guid tenantId, AuditQuery query, CancellationToken ct = default);

    /// <summary>Tenant members for the person filter (tenant admins only).</summary>
    Task<IReadOnlyList<AuditPersonOption>> ListPeopleAsync(Guid userId, Guid tenantId, CancellationToken ct = default);

    /// <summary>
    /// Verifies the tenant chain (tenant admins), or with <paramref name="personalChain"/> the installation's personal
    /// chain (system admins) — recomputes every hash and checks the out-of-band anchor.
    /// </summary>
    Task<AuditChainStatus> VerifyChainAsync(Guid userId, Guid tenantId, bool personalChain, CancellationToken ct = default);

    /// <summary>
    /// The whole filtered result (all pages, at most <paramref name="maxRows"/> rows) as CSV — UTF-8 text, one header
    /// line, formula-safe cells. Same rights as <see cref="QueryAsync"/>; audited as <c>AuditExport</c>.
    /// </summary>
    Task<string> ExportCsvAsync(Guid userId, Guid tenantId, AuditQuery query, int maxRows = 50_000, CancellationToken ct = default);
}

/// <summary>Field names recorded with <see cref="AuditAction.Show"/> / <see cref="AuditAction.Copy"/> (the entry's Reason).</summary>
public static class AuditedField
{
    public const string Password = "Password";
    public const string Value = "Value";
    public const string Note = "Note";
    public const string Totp = "Totp";
    public const string TotpCode = "TotpCode";
    public const string Username = "Username";

    /// <summary>The names a caller may record — anything else is refused, so the field stays a closed vocabulary.</summary>
    public static IReadOnlySet<string> All { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        Password, Value, Note, Totp, TotpCode, Username,
    };
}

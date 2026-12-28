using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.ValueObjects;
using Am.Keyward.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Am.Keyward.Infrastructure.Tenancy;

/// <summary>
/// The central authorization decision point. It resolves the resource's true owning tenant
/// (authoritatively, from the database) and confirms it matches the server-authoritative current tenant
/// — so a caller cannot reach another tenant's resource even if the query filter were bypassed.
/// v0.1 enforces tenant isolation only; fine-grained per-user / per-group <c>AccessGrant</c> evaluation
/// is layered in here when human vaults arrive, without changing the call sites.
/// </summary>
public sealed class TenantAuthorizationService(IDbContextFactory<KeywardDbContext> dbFactory, ICurrentTenant tenant) : IKeywardAccessPolicy
{
    public async ValueTask<bool> IsAllowedAsync(Guid? userId, GrantScope resource, Permission action, CancellationToken ct = default)
    {
        var current = tenant.TenantId;
        if (current is null)
        {
            return false; // No tenant scope established -> deny; system operations use an elevated path.
        }

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);

        // Vaults are ACL-controlled within the tenant: access requires a grant to the user (group grants
        // are layered on later). Tenant isolation (filter + RLS) is the outer boundary; this is the refiner.
        if (resource.Kind == GrantScopeKind.Vault)
        {
            return userId is not null && await HasVaultGrantAsync(db, userId.Value, resource.TargetId, action, ct).ConfigureAwait(false);
        }

        // Projects/environments (software secrets): tenant-wide within the current tenant.
        var resourceTenant = await ResolveResourceTenantAsync(db, resource, ct).ConfigureAwait(false);
        return resourceTenant is not null && resourceTenant == current;
    }

    private static async Task<bool> HasVaultGrantAsync(KeywardDbContext db, Guid userId, Guid vaultId, Permission action, CancellationToken ct) =>
        (await VaultsWithGrantAsync(db, userId, [vaultId], action, ct).ConfigureAwait(false)).Contains(vaultId);

    /// <summary>
    /// The vaults among <paramref name="vaultIds"/> on which <paramref name="userId"/> holds at least
    /// <paramref name="action"/> — direct user grants plus grants of any group the user belongs to — in two
    /// queries whatever the number of vaults. The one place the vault-grant rule lives (single and batched checks).
    /// </summary>
    internal static async Task<IReadOnlySet<Guid>> VaultsWithGrantAsync(
        KeywardDbContext db, Guid userId, IReadOnlyCollection<Guid> vaultIds, Permission action, CancellationToken ct)
    {
        var permissions = await VaultPermissionsAsync(db, userId, vaultIds, ct).ConfigureAwait(false);
        return permissions.Where(p => p.Value >= action).Select(p => p.Key).ToHashSet();
    }

    /// <summary>The highest permission <paramref name="userId"/> holds on each of <paramref name="vaultIds"/>; a vault
    /// without a grant is not in the result.</summary>
    internal static async Task<IReadOnlyDictionary<Guid, Permission>> VaultPermissionsAsync(
        KeywardDbContext db, Guid userId, IReadOnlyCollection<Guid> vaultIds, CancellationToken ct)
    {
        if (vaultIds.Count == 0)
        {
            return new Dictionary<Guid, Permission>();
        }

        var groupIds = await db.GroupMemberships
            .Where(m => m.UserId == userId)
            .Select(m => m.GroupId)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        // Permission is stored as a string, so compare the levels in memory (the set per user and vault is tiny).
        var grants = await db.AccessGrants
            .Where(g => g.Scope.Kind == GrantScopeKind.Vault
                     && vaultIds.Contains(g.Scope.TargetId)
                     && ((g.PrincipalType == PrincipalType.User && g.PrincipalId == userId)
                         || (g.PrincipalType == PrincipalType.Group && groupIds.Contains(g.PrincipalId))))
            .Select(g => new { g.Scope.TargetId, g.Permission })
            .ToListAsync(ct)
            .ConfigureAwait(false);

        return grants.GroupBy(g => g.TargetId).ToDictionary(g => g.Key, g => g.Max(x => x.Permission));
    }

    private static async Task<Guid?> ResolveResourceTenantAsync(KeywardDbContext db, GrantScope resource, CancellationToken ct) =>
        resource.Kind switch
        {
            GrantScopeKind.Project => await db.Projects.IgnoreQueryFilters()
                .Where(p => p.Id == resource.TargetId)
                .Select(p => (Guid?)p.TenantId)
                .FirstOrDefaultAsync(ct).ConfigureAwait(false),
            GrantScopeKind.Environment => await db.RuntimeEnvironments.IgnoreQueryFilters()
                .Where(e => e.Id == resource.TargetId)
                .Select(e => (Guid?)e.TenantId)
                .FirstOrDefaultAsync(ct).ConfigureAwait(false),
            _ => null, // Vault scope resolves once human vaults exist.
        };
}

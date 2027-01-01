using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Infrastructure.Tenancy;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Am.Keyward.Infrastructure.Persistence;

/// <summary>
/// The start page (decision T3519 A). «Last used» is read from the user's own audit entries — both chains: the tenant's and
/// the personal one, the latter in a child scope without a tenant, because row-level security shows it only there. Which
/// vaults count is decided by <see cref="IVaultService"/>'s own lists, so nothing shows here that the vaults page would not.
/// </summary>
public sealed class StartPageService(
    IDbContextFactory<KeywardDbContext> dbFactory,
    IServiceScopeFactory scopeFactory,
    IVaultService vaults,
    IAgentTokenService agentTokens,
    IClock clock,
    ICurrentTenant tenant,
    ICurrentUser currentUser) : IStartPageService
{
    // Rows read per chain to find MaxRecent different things: opening, showing and copying one entry are three rows.
    private const int AuditRows = 80;

    private static readonly string[] RecentTypes = [.. AuditViewService.ItemTypes, "SoftwareSecret", "SoftwareSecretVersion"];

    public async Task<KeywardUserRoles> GetRolesAsync(Guid userId, Guid tenantId, CancellationToken ct = default)
    {
        EnsureScopes(userId, tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var isSystemAdmin = await db.Users.AnyAsync(u => u.Id == userId && u.IsSystemAdmin, ct).ConfigureAwait(false);
        var isTenantAdmin = isSystemAdmin || await db.TenantMemberships.AnyAsync(
            m => m.TenantId == tenantId && m.UserId == userId && m.Role == TenantRole.TenantAdmin, ct).ConfigureAwait(false);
        var canManage = isTenantAdmin || await SoftwareOperatorGuard.IsOperatorAsync(db, tenantId, userId, ct).ConfigureAwait(false);
        return new KeywardUserRoles(isSystemAdmin, isTenantAdmin, canManage);
    }

    public async Task<StartPageData> GetAsync(Guid userId, Guid tenantId, CancellationToken ct = default)
    {
        var roles = await GetRolesAsync(userId, tenantId, ct).ConfigureAwait(false);
        var vaultNames = (await vaults.ListVaultsAsync(userId, ct).ConfigureAwait(false))
            .Concat(await vaults.ListSharedVaultsAsync(userId, tenantId, ct).ConfigureAwait(false))
            .DistinctBy(v => v.Id)
            .ToDictionary(v => v.Id, v => v.Name);
        var vaultIds = vaultNames.Keys.ToList();
        var activeTokens = (await agentTokens.ListAsync(userId, tenantId, ct).ConfigureAwait(false)).Where(t => t.IsActive).ToList();

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var entryCount = vaultIds.Count == 0
            ? 0
            : await db.VaultItems.AsNoTracking().CountAsync(i => vaultIds.Contains(i.VaultId), ct).ConfigureAwait(false);
        var applicationCount = await db.Projects.AsNoTracking().CountAsync(p => p.TenantId == tenantId, ct).ConfigureAwait(false);

        var used = await UsedAsync(db, userId, tenantId, ct).ConfigureAwait(false);
        var recent = await RecentAsync(db, used, vaultNames, tenantId, roles.CanManageApplications, ct).ConfigureAwait(false);

        var until = clock.UtcNow.AddDays(IStartPageService.AttentionDays);
        var attention = activeTokens
            .Where(t => t.ExpiresAt <= until)
            .Select(t => new AttentionEntry(AttentionKind.AgentToken, t.Name, t.ExpiresAt))
            .ToList();
        if (roles.CanManageApplications)
        {
            attention.AddRange(await ApplicationAttentionAsync(db, tenantId, until, ct).ConfigureAwait(false));
        }

        return new StartPageData(
            vaultIds.Count, entryCount, applicationCount, activeTokens.Count, recent,
            [.. attention.OrderBy(a => a.DueAt).ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)]);
    }

    /// <summary>What the user touched last, newest first, each thing once: its id with the time.</summary>
    private async Task<List<(Guid Id, DateTimeOffset At)>> UsedAsync(KeywardDbContext db, Guid userId, Guid tenantId, CancellationToken ct)
    {
        var subjects = await DbAuditSubjectDirectory.PseudonymsOfAsync(db, userId, ct).ConfigureAwait(false);
        if (subjects.Count == 0)
        {
            return [];
        }

        var rows = await OwnRowsAsync(db, tenantId, subjects, ct).ConfigureAwait(false);

        var scope = scopeFactory.CreateAsyncScope();
        try
        {
            scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(userId);
            await using var personal = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<KeywardDbContext>>()
                .CreateDbContextAsync(ct).ConfigureAwait(false);
            rows.AddRange(await OwnRowsAsync(personal, null, subjects, ct).ConfigureAwait(false));
        }
        finally
        {
            await scope.DisposeAsync().ConfigureAwait(false);
        }

        return [.. rows.GroupBy(r => r.Id).Select(g => (g.Key, g.Max(r => r.At))).OrderByDescending(r => r.Item2)];
    }

    // In person only: what an agent token did for the user is not something the user used.
    private static async Task<List<(Guid Id, DateTimeOffset At)>> OwnRowsAsync(
        KeywardDbContext db, Guid? tenantId, List<Guid> subjects, CancellationToken ct)
    {
        var rows = await db.AuditEntries.AsNoTracking()
            .Where(a => a.TenantId == tenantId && a.ActorPseudonymId != null && subjects.Contains(a.ActorPseudonymId.Value)
                && a.ActorKind == ActorKind.User && a.ResourceId != null && RecentTypes.Contains(a.ResourceType))
            .OrderByDescending(a => a.Sequence)
            .Take(AuditRows)
            .Select(a => new { Id = a.ResourceId!.Value, a.OccurredAt })
            .ToListAsync(ct)
            .ConfigureAwait(false);
        return [.. rows.Select(r => (r.Id, r.OccurredAt))];
    }

    // Names what still exists and is still within the user's reach; the rest (deleted, moved, no longer shared) drops out.
    private static async Task<IReadOnlyList<RecentEntry>> RecentAsync(
        KeywardDbContext db, List<(Guid Id, DateTimeOffset At)> used, Dictionary<Guid, string> vaultNames, Guid tenantId,
        bool canManageApplications, CancellationToken ct)
    {
        if (used.Count == 0)
        {
            return [];
        }

        var ids = used.Select(u => u.Id).ToList();
        var vaultIds = vaultNames.Keys.ToList();
        var entries = new Dictionary<Guid, RecentEntry>();
        foreach (var i in await db.VaultItems.AsNoTracking()
                     .Where(i => ids.Contains(i.Id) && vaultIds.Contains(i.VaultId))
                     .Select(i => new { i.Id, i.Name, i.Type, i.VaultId, i.PublicId })
                     .ToListAsync(ct).ConfigureAwait(false))
        {
            entries[i.Id] = new RecentEntry(RecentEntryKind.VaultItem, i.Name, vaultNames[i.VaultId], default, i.Type, i.PublicId, VaultId: i.VaultId);
        }

        if (canManageApplications)
        {
            foreach (var s in await db.SoftwareSecrets.AsNoTracking()
                         .Where(s => ids.Contains(s.Id))
                         .Join(db.Projects.Where(p => p.TenantId == tenantId), s => s.ProjectId, p => p.Id, (s, p) => new { s.Id, s.Key, s.ProjectId, p.Name })
                         .ToListAsync(ct).ConfigureAwait(false))
            {
                entries[s.Id] = new RecentEntry(RecentEntryKind.ApplicationKey, s.Key.Value, s.Name, default, ApplicationId: s.ProjectId);
            }
        }

        return [.. used
            .Where(u => entries.ContainsKey(u.Id))
            .Take(IStartPageService.MaxRecent)
            .Select(u => entries[u.Id] with { UsedAt = u.At })];
    }

    private async Task<IEnumerable<AttentionEntry>> ApplicationAttentionAsync(
        KeywardDbContext db, Guid tenantId, DateTimeOffset until, CancellationToken ct)
    {
        var now = clock.UtcNow;
        var applications = await db.Projects.AsNoTracking()
            .Where(p => p.TenantId == tenantId)
            .ToDictionaryAsync(p => p.Id, p => p.Name, ct).ConfigureAwait(false);
        var applicationIds = applications.Keys.ToList();

        // Overdue values stay in the list: the date is advisory, so the old value is still in use.
        var values = await (
                from v in db.SecretValues.AsNoTracking()
                join s in db.SoftwareSecrets.AsNoTracking() on v.SoftwareSecretId equals s.Id
                where applicationIds.Contains(s.ProjectId) && v.ExpiresAt != null && v.ExpiresAt <= until
                select new { s.ProjectId, s.Key, v.EnvironmentId, v.ExpiresAt })
            .ToListAsync(ct).ConfigureAwait(false);
        var tokens = await db.SoftwareClientTokens.AsNoTracking()
            .Where(t => t.TenantId == tenantId && t.TokenHash != "" && t.RevokedAt == null
                && t.ExpiresAt != null && t.ExpiresAt > now && t.ExpiresAt <= until)
            .Select(t => new { t.ProjectId, t.EnvironmentId, t.Name, t.ExpiresAt })
            .ToListAsync(ct).ConfigureAwait(false);

        var environmentIds = values.Select(v => v.EnvironmentId).Concat(tokens.Select(t => t.EnvironmentId)).Distinct().ToList();
        var environments = (await db.RuntimeEnvironments.AsNoTracking()
                .Where(e => environmentIds.Contains(e.Id))
                .Select(e => new { e.Id, e.Name })
                .ToListAsync(ct).ConfigureAwait(false))
            .ToDictionary(e => e.Id, e => e.Name.Value);

        return values
            .Select(v => new AttentionEntry(AttentionKind.SecretValue, v.Key.Value, v.ExpiresAt!.Value, v.ProjectId,
                applications[v.ProjectId], environments.GetValueOrDefault(v.EnvironmentId)))
            .Concat(tokens.Where(t => applications.ContainsKey(t.ProjectId)).Select(t => new AttentionEntry(
                AttentionKind.AppToken, t.Name, t.ExpiresAt!.Value, t.ProjectId,
                applications[t.ProjectId], environments.GetValueOrDefault(t.EnvironmentId))));
    }

    private void EnsureScopes(Guid userId, Guid tenantId)
    {
        if (currentUser.UserId != userId)
        {
            throw new UnauthorizedAccessException("User scope mismatch: the request's user does not match the authenticated user.");
        }

        if (tenant.TenantId != tenantId)
        {
            throw new UnauthorizedAccessException("Tenant scope mismatch: the request's tenant does not match the authenticated scope.");
        }
    }
}

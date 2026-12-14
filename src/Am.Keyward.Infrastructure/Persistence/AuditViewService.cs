using System.Globalization;
using System.Text;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.Access;
using Am.Keyward.Core.Domain.Audit;
using Am.Keyward.Infrastructure.Tenancy;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Am.Keyward.Infrastructure.Persistence;

/// <summary>
/// The audit view (decision T2350 A+). Reads ONE audit chain per query — the tenant's, or the personal chain of the
/// installation — newest first, paged by sequence number, and resolves names: the actor through the crypto-shredding
/// directory (an erased actor stays nameless), tokens, vaults, entries, applications and the like from their tables
/// (a deleted resource has no name any more).
/// <para>
/// Rights («by role»): every user reads what they did in the tenant and in their personal vaults; whoever holds Manage
/// on a team vault (or owns a personal vault) reads that vault and its entries; tenant admins and system admins read the
/// whole tenant, a person's trail and verify the chain. The personal chain is shared by every user's personal vaults, so
/// it is never read whole: only entries whose actor is the caller, or which concern the caller's own vault.
/// </para>
/// <para>
/// The personal chain is only visible to a connection WITHOUT a tenant (row-level security), so those reads run in a
/// child scope that sets the user and leaves the tenant unset — never with the system read bypass.
/// </para>
/// </summary>
public sealed class AuditViewService(
    IDbContextFactory<KeywardDbContext> dbFactory,
    IServiceScopeFactory scopeFactory,
    DbAuditSink audit,
    DbAuditSubjectDirectory subjects,
    IAuditChainVerifier verifier,
    ICurrentTenant tenant,
    ICurrentUser currentUser) : IAuditViewService
{
    /// <summary>Resource types whose id is a vault item.</summary>
    internal static readonly string[] ItemTypes = ["VaultItem", "VaultItemTotp", "VaultItemMetadata", "VaultItemVersion"];

    /// <summary>Resource types whose id is a vault.</summary>
    internal static readonly string[] VaultTypes = ["Vault", "VaultAgentAccess", "VaultList", "VaultExport", "VaultItem"];

    private static readonly string[] VaultCategory =
        ["Vault", "VaultItem", "VaultItemTotp", "VaultItemMetadata", "VaultItemVersion", "VaultList", "VaultSearch", "VaultExport", "VaultAgentAccess", "Folder"];

    private static readonly string[] ApplicationCategory =
        ["Project", "ApplicationList", "ApplicationTokens", "ApplicationStatistics", "ExpiringList", "Environment", "SoftwareSecret",
         "SecretValueRotation", "SoftwareSecretVersion", "SoftwareClientToken", "TokenAccessMonitor", "DefaultEnvironment"];

    private static readonly string[] AgentCategory = ["AgentToken", "RevealRequest"];

    public async Task<AuditAccess> GetAccessAsync(Guid userId, Guid tenantId, CancellationToken ct = default)
    {
        EnsureScopes(userId, tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var (isSystemAdmin, isTenantAdmin) = await RolesAsync(db, userId, tenantId, ct).ConfigureAwait(false);

        var options = new List<AuditVaultOption>();
        var personal = await db.Vaults.AsNoTracking()
            .Where(v => v.TenantId == null && v.OwnerUserId == userId)
            .OrderBy(v => v.Name)
            .Select(v => new AuditVaultOption(v.Id, v.Name, true))
            .ToListAsync(ct).ConfigureAwait(false);

        var teamVaults = await db.Vaults.AsNoTracking()
            .Where(v => v.TenantId == tenantId)
            .OrderBy(v => v.Name)
            .Select(v => new { v.Id, v.Name })
            .ToListAsync(ct).ConfigureAwait(false);
        var managed = isTenantAdmin
            ? teamVaults.Select(v => v.Id).ToHashSet()
            : (await TenantAuthorizationService.VaultsWithGrantAsync(db, userId, teamVaults.Select(v => v.Id).ToList(), Permission.Manage, ct)
                .ConfigureAwait(false)).ToHashSet();

        options.AddRange(teamVaults.Where(v => managed.Contains(v.Id)).Select(v => new AuditVaultOption(v.Id, v.Name, false)));
        options.AddRange(personal);
        return new AuditAccess(isTenantAdmin, isSystemAdmin, options);
    }

    public async Task<IReadOnlyList<AuditPersonOption>> ListPeopleAsync(Guid userId, Guid tenantId, CancellationToken ct = default)
    {
        EnsureScopes(userId, tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureTenantAdminAsync(db, userId, tenantId, ct).ConfigureAwait(false);

        return await db.TenantMemberships.AsNoTracking()
            .Where(m => m.TenantId == tenantId)
            .Join(db.Users, m => m.UserId, u => u.Id, (m, u) => new { u.Id, u.DisplayName })
            .OrderBy(x => x.DisplayName)
            .Select(x => new AuditPersonOption(x.Id, x.DisplayName))
            .ToListAsync(ct).ConfigureAwait(false);
    }

    public async Task<AuditChainStatus> VerifyChainAsync(Guid userId, Guid tenantId, bool personalChain, CancellationToken ct = default)
    {
        EnsureScopes(userId, tenantId);
        await using (var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false))
        {
            var (isSystemAdmin, isTenantAdmin) = await RolesAsync(db, userId, tenantId, ct).ConfigureAwait(false);
            if (personalChain ? !isSystemAdmin : !isTenantAdmin)
            {
                throw new UnauthorizedAccessException(personalChain
                    ? "Verifying the personal audit chain requires the system-admin role."
                    : "Verifying the audit chain requires the tenant-admin role.");
            }
        }

        if (!personalChain)
        {
            return await verifier.VerifyAsync(tenantId, ct).ConfigureAwait(false);
        }

        var scope = PersonalScope(userId);
        try
        {
            return await scope.ServiceProvider.GetRequiredService<IAuditChainVerifier>().VerifyAsync(null, ct).ConfigureAwait(false);
        }
        finally
        {
            await scope.DisposeAsync().ConfigureAwait(false);
        }
    }

    public async Task<AuditPage> QueryAsync(Guid userId, Guid tenantId, AuditQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        EnsureScopes(userId, tenantId);
        var take = Math.Clamp(query.Take, 1, AuditQuery.MaxTake);
        var plan = await PlanAsync(userId, tenantId, query, ct).ConfigureAwait(false);
        return await ReadPageAsync(userId, plan, query, take, ct).ConfigureAwait(false);
    }

    public async Task<string> ExportCsvAsync(Guid userId, Guid tenantId, AuditQuery query, int maxRows = 50_000, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        EnsureScopes(userId, tenantId);
        var plan = await PlanAsync(userId, tenantId, query, ct).ConfigureAwait(false);

        var csv = new StringBuilder();
        csv.Append("OccurredAtUtc,Chain,Sequence,Action,ActorKind,Actor,Token,ResourceType,ResourceId,Resource,Container,Detail\r\n");
        var rows = 0;
        long? before = query.Before;
        do
        {
            var page = await ReadPageAsync(userId, plan, query with { Before = before }, Math.Min(AuditQuery.MaxTake, maxRows - rows), ct)
                .ConfigureAwait(false);
            foreach (var e in page.Entries)
            {
                csv.Append(Cell(e.OccurredAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))).Append(',')
                   .Append(Cell(e.PersonalChain ? "personal" : "tenant")).Append(',')
                   .Append(e.Sequence.ToString(CultureInfo.InvariantCulture)).Append(',')
                   .Append(Cell(e.Action.ToString())).Append(',')
                   .Append(Cell(e.ActorKind?.ToString() ?? "")).Append(',')
                   .Append(Cell(e.ActorErased ? "(erased)" : e.ActorName)).Append(',')
                   .Append(Cell(e.ActorTokenName ?? e.ActorTokenId?.ToString("D") ?? "")).Append(',')
                   .Append(Cell(e.ResourceType)).Append(',')
                   .Append(Cell(e.ResourceId?.ToString("D") ?? "")).Append(',')
                   .Append(Cell(e.ResourceName ?? "")).Append(',')
                   .Append(Cell(e.ContainerName ?? "")).Append(',')
                   .Append(Cell(e.Reason ?? "")).Append("\r\n");
            }

            rows += page.Entries.Count;
            before = page.NextBefore;
        }
        while (before is not null && rows < maxRows);

        // The export hands the trail out of the system: it is itself a trail entry, on the chain that was exported.
        await using (var access = Chain(userId, plan.PersonalChain))
        {
            await using var db = await access.Factory.CreateDbContextAsync(ct).ConfigureAwait(false);
            await access.Sink.AppendAsync(db, new AuditRequest(
                plan.PersonalChain ? null : tenantId, AuditAction.Export, "AuditExport", query.ScopeId, userId,
                $"{query.Scope}: {rows} row(s)"), ct).ConfigureAwait(false);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }

        return csv.ToString();
    }

    // --- planning: which chain, which filter, after the rights check ---

    /// <summary>What one query reads: the chain, and the narrowing the scope implies (null = no narrowing of that kind).</summary>
    private sealed record Plan(
        bool PersonalChain,
        IReadOnlyList<Guid>? ActorPseudonyms,
        Guid? ItemId,
        Guid? VaultId,
        IReadOnlyList<Guid>? VaultItemIds,
        IReadOnlyList<Guid>? VaultFolderIds,
        IReadOnlyList<Guid>? PersonalVaultIds);

    private async Task<Plan> PlanAsync(Guid userId, Guid tenantId, AuditQuery query, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var (_, isTenantAdmin) = await RolesAsync(db, userId, tenantId, ct).ConfigureAwait(false);

        switch (query.Scope)
        {
            case AuditViewScope.Own:
                return new Plan(false, await SubjectsOfAsync(db, userId, ct).ConfigureAwait(false), null, null, null, null, null);

            case AuditViewScope.Personal:
            {
                // The caller's own entries, plus whatever concerns their own personal vaults (e.g. a retention removal).
                var own = await db.Vaults.AsNoTracking()
                    .Where(v => v.TenantId == null && v.OwnerUserId == userId)
                    .Select(v => v.Id)
                    .ToListAsync(ct).ConfigureAwait(false);
                return new Plan(true, await SubjectsOfAsync(db, userId, ct).ConfigureAwait(false), null, null, null, null, own);
            }

            case AuditViewScope.Tenant:
                await EnsureTenantAdminAsync(db, userId, tenantId, ct).ConfigureAwait(false);
                return new Plan(false, null, null, null, null, null, null);

            case AuditViewScope.Person:
            {
                await EnsureTenantAdminAsync(db, userId, tenantId, ct).ConfigureAwait(false);
                var personId = query.ScopeId ?? throw new ArgumentException("A person query needs the person's id.", nameof(query));
                return new Plan(false, await SubjectsOfAsync(db, personId, ct).ConfigureAwait(false), null, null, null, null, null);
            }

            case AuditViewScope.Vault:
            {
                var vaultId = query.ScopeId ?? throw new ArgumentException("A vault query needs the vault's id.", nameof(query));
                var personal = await EnsureVaultReaderAsync(db, userId, tenantId, vaultId, isTenantAdmin, ct).ConfigureAwait(false);
                var items = await db.VaultItems.AsNoTracking().Where(i => i.VaultId == vaultId).Select(i => i.Id).ToListAsync(ct).ConfigureAwait(false);
                var folders = await db.Folders.AsNoTracking().Where(f => f.VaultId == vaultId).Select(f => f.Id).ToListAsync(ct).ConfigureAwait(false);
                return new Plan(personal, null, null, vaultId, items, folders, null);
            }

            case AuditViewScope.Item:
            {
                var itemId = query.ScopeId ?? throw new ArgumentException("An entry query needs the entry's id.", nameof(query));
                var vaultId = await db.VaultItems.AsNoTracking()
                    .Where(i => i.Id == itemId)
                    .Select(i => (Guid?)i.VaultId)
                    .FirstOrDefaultAsync(ct).ConfigureAwait(false)
                    ?? throw new InvalidOperationException($"Item {itemId} not found.");
                var personal = await EnsureVaultReaderAsync(db, userId, tenantId, vaultId, isTenantAdmin, ct).ConfigureAwait(false);
                return new Plan(personal, null, itemId, null, null, null, null);
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(query), query.Scope, "Unknown audit scope.");
        }
    }

    // Personal vault: its owner only. Team vault: Manage on it, or the tenant-admin role. Returns whether it is personal.
    private static async Task<bool> EnsureVaultReaderAsync(
        KeywardDbContext db, Guid userId, Guid tenantId, Guid vaultId, bool isTenantAdmin, CancellationToken ct)
    {
        var vault = await db.Vaults.AsNoTracking()
            .Where(v => v.Id == vaultId)
            .Select(v => new { v.TenantId, v.OwnerUserId })
            .FirstOrDefaultAsync(ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Vault {vaultId} not found.");

        if (vault.TenantId is null)
        {
            return vault.OwnerUserId == userId
                ? true
                : throw new UnauthorizedAccessException("Not authorized for this vault's trail.");
        }

        if (vault.TenantId != tenantId)
        {
            throw new UnauthorizedAccessException("Not authorized for this vault's trail.");
        }

        if (!isTenantAdmin
            && !(await TenantAuthorizationService.VaultsWithGrantAsync(db, userId, [vaultId], Permission.Manage, ct).ConfigureAwait(false)).Contains(vaultId))
        {
            throw new UnauthorizedAccessException("Reading a vault's trail requires Manage on the vault or the tenant-admin role.");
        }

        return false;
    }

    // --- reading one page ---

    private async Task<AuditPage> ReadPageAsync(Guid userId, Plan plan, AuditQuery query, int take, CancellationToken ct)
    {
        await using var access = Chain(userId, plan.PersonalChain);
        await using var db = await access.Factory.CreateDbContextAsync(ct).ConfigureAwait(false);

        var chain = plan.PersonalChain ? null : tenant.TenantId;
        var entries = db.AuditEntries.AsNoTracking().Where(a => a.TenantId == chain);

        if (plan.ActorPseudonyms is { } actors)
        {
            if (plan.PersonalVaultIds is { Count: > 0 } ownVaults)
            {
                entries = entries.Where(a => (a.ActorPseudonymId != null && actors.Contains(a.ActorPseudonymId.Value))
                    || (a.ResourceId != null && a.ResourceType == "Vault" && ownVaults.Contains(a.ResourceId.Value)));
            }
            else
            {
                entries = entries.Where(a => a.ActorPseudonymId != null && actors.Contains(a.ActorPseudonymId.Value));
            }
        }

        if (plan.ItemId is { } itemId)
        {
            entries = entries.Where(a => a.ResourceId == itemId && ItemTypes.Contains(a.ResourceType));
        }

        if (plan.VaultId is { } vaultId)
        {
            var items = plan.VaultItemIds ?? [];
            var folders = plan.VaultFolderIds ?? [];
            entries = entries.Where(a => a.ResourceId != null
                && ((a.ResourceId == vaultId && VaultTypes.Contains(a.ResourceType))
                    || (ItemTypes.Contains(a.ResourceType) && items.Contains(a.ResourceId.Value))
                    || (a.ResourceType == "Folder" && folders.Contains(a.ResourceId.Value))));
        }

        if (query.From is { } from)
        {
            entries = entries.Where(a => a.OccurredAt >= from);
        }

        if (query.To is { } to)
        {
            entries = entries.Where(a => a.OccurredAt < to);
        }

        if (query.Action is { } action)
        {
            entries = entries.Where(a => a.Action == action);
        }

        if (query.ActorKind is { } kind)
        {
            entries = entries.Where(a => a.ActorKind == kind);
        }

        if (query.Category is { } category)
        {
            entries = category switch
            {
                AuditResourceCategory.Vaults => entries.Where(a => VaultCategory.Contains(a.ResourceType)),
                AuditResourceCategory.Applications => entries.Where(a => ApplicationCategory.Contains(a.ResourceType)),
                AuditResourceCategory.Agents => entries.Where(a => AgentCategory.Contains(a.ResourceType)),
                _ => entries.Where(a => !VaultCategory.Contains(a.ResourceType) && !ApplicationCategory.Contains(a.ResourceType)
                    && !AgentCategory.Contains(a.ResourceType)),
            };
        }

        if (query.Before is { } before)
        {
            entries = entries.Where(a => a.Sequence < before);
        }

        var rows = await entries
            .OrderByDescending(a => a.Sequence)
            .Take(take + 1)
            .ToListAsync(ct).ConfigureAwait(false);
        var more = rows.Count > take;
        if (more)
        {
            rows.RemoveAt(rows.Count - 1);
        }

        var views = await ResolveAsync(db, rows, plan.PersonalChain, ct).ConfigureAwait(false);
        return new AuditPage(views, more && rows.Count > 0 ? rows[^1].Sequence : null);
    }

    private async Task<IReadOnlyList<AuditEntryView>> ResolveAsync(KeywardDbContext db, List<AuditEntry> rows, bool personalChain, CancellationToken ct)
    {
        var pii = await subjects.ReadPiiAsync(
            db, rows.Where(r => r.ActorPseudonymId is not null).Select(r => r.ActorPseudonymId!.Value).ToList(), ct).ConfigureAwait(false);

        var tokenIds = rows.Where(r => r.ActorTokenId is not null).Select(r => r.ActorTokenId!.Value).Distinct().ToList();
        var tokenNames = await TokenNamesAsync(db, tokenIds, ct).ConfigureAwait(false);
        var names = await ResourceNamesAsync(db, rows, ct).ConfigureAwait(false);

        return rows.Select(r =>
        {
            var erased = false;
            var actorName = "";
            if (r.ActorPseudonymId is { } pseudonym)
            {
                if (pii.TryGetValue(pseudonym, out var subject))
                {
                    erased = subject is null;
                    actorName = subject?.DisplayName ?? "";
                }
            }

            names.TryGetValue((r.ResourceType, r.ResourceId ?? Guid.Empty), out var resource);
            return new AuditEntryView(
                personalChain, r.Sequence, r.OccurredAt, r.Action, r.ResourceType, r.ResourceId, resource.Name, resource.Container,
                r.ActorKind, actorName, erased, r.ActorTokenId,
                r.ActorTokenId is { } tokenId ? tokenNames.GetValueOrDefault(tokenId) : null,
                r.Reason);
        }).ToList();
    }

    private static async Task<Dictionary<Guid, string>> TokenNamesAsync(KeywardDbContext db, List<Guid> tokenIds, CancellationToken ct)
    {
        var result = new Dictionary<Guid, string>();
        if (tokenIds.Count == 0)
        {
            return result;
        }

        foreach (var t in await db.AgentTokens.AsNoTracking().Where(t => tokenIds.Contains(t.Id)).Select(t => new { t.Id, t.Name }).ToListAsync(ct).ConfigureAwait(false))
        {
            result[t.Id] = t.Name;
        }

        foreach (var t in await db.SoftwareClientTokens.AsNoTracking().Where(t => tokenIds.Contains(t.Id)).Select(t => new { t.Id, t.Name }).ToListAsync(ct).ConfigureAwait(false))
        {
            result[t.Id] = t.Name;
        }

        return result;
    }

    // Names of the resources on one page, one query per kind. What no longer exists simply has no name.
    private static async Task<Dictionary<(string Type, Guid Id), (string? Name, string? Container)>> ResourceNamesAsync(
        KeywardDbContext db, List<AuditEntry> rows, CancellationToken ct)
    {
        var result = new Dictionary<(string, Guid), (string?, string?)>();
        List<Guid> Ids(params string[] types) =>
            rows.Where(r => r.ResourceId is not null && types.Contains(r.ResourceType)).Select(r => r.ResourceId!.Value).Distinct().ToList();
        void Put(IEnumerable<string> types, Guid id, string? name, string? container)
        {
            foreach (var type in types)
            {
                result.TryAdd((type, id), (name, container));
            }
        }

        // Vaults first, so their names also serve as containers.
        var vaultIds = Ids(VaultTypes).Concat(Ids("Folder", "VaultItem")).Distinct().ToList();
        var vaults = vaultIds.Count == 0
            ? new Dictionary<Guid, string>()
            : await db.Vaults.AsNoTracking().Where(v => vaultIds.Contains(v.Id)).ToDictionaryAsync(v => v.Id, v => v.Name, ct).ConfigureAwait(false);

        var itemIds = Ids(ItemTypes);
        if (itemIds.Count > 0)
        {
            var items = await db.VaultItems.AsNoTracking().Where(i => itemIds.Contains(i.Id))
                .Select(i => new { i.Id, i.Name, i.VaultId }).ToListAsync(ct).ConfigureAwait(false);
            var containerIds = items.Select(i => i.VaultId).Where(id => !vaults.ContainsKey(id)).Distinct().ToList();
            if (containerIds.Count > 0)
            {
                foreach (var v in await db.Vaults.AsNoTracking().Where(v => containerIds.Contains(v.Id)).Select(v => new { v.Id, v.Name }).ToListAsync(ct).ConfigureAwait(false))
                {
                    vaults[v.Id] = v.Name;
                }
            }

            foreach (var i in items)
            {
                Put(ItemTypes, i.Id, i.Name, vaults.GetValueOrDefault(i.VaultId));
            }
        }

        foreach (var (id, name) in vaults)
        {
            // An import is audited as «VaultItem» with the vault's id: an item lookup found nothing, the vault answers.
            Put(VaultTypes, id, name, null);
        }

        var folderIds = Ids("Folder");
        if (folderIds.Count > 0)
        {
            foreach (var f in await db.Folders.AsNoTracking().Where(f => folderIds.Contains(f.Id)).Select(f => new { f.Id, f.Name, f.VaultId }).ToListAsync(ct).ConfigureAwait(false))
            {
                Put(["Folder"], f.Id, f.Name, vaults.GetValueOrDefault(f.VaultId));
            }
        }

        var projectIds = Ids("Project", "ApplicationTokens", "ApplicationStatistics");
        var secretIds = Ids("SoftwareSecret", "SoftwareSecretVersion");
        var valueIds = Ids("SecretValueRotation");
        var environmentIds = Ids("Environment");
        var appTokenIds = Ids("SoftwareClientToken");

        var secrets = await db.SoftwareSecrets.AsNoTracking().Where(s => secretIds.Contains(s.Id))
            .Select(s => new { s.Id, s.Key, s.ProjectId }).ToListAsync(ct).ConfigureAwait(false);
        var values = await db.SecretValues.AsNoTracking().Where(v => valueIds.Contains(v.Id))
            .Join(db.SoftwareSecrets, v => v.SoftwareSecretId, s => s.Id, (v, s) => new { v.Id, s.Key, s.ProjectId, v.EnvironmentId })
            .ToListAsync(ct).ConfigureAwait(false);
        var environmentLookup = environmentIds.Concat(values.Select(v => v.EnvironmentId)).Distinct().ToList();
        var environments = await db.RuntimeEnvironments.AsNoTracking()
            .Where(e => environmentLookup.Contains(e.Id))
            .Select(e => new { e.Id, e.Name, e.ProjectId }).ToListAsync(ct).ConfigureAwait(false);
        var appTokens = await db.SoftwareClientTokens.AsNoTracking().Where(t => appTokenIds.Contains(t.Id))
            .Select(t => new { t.Id, t.Name, t.ProjectId }).ToListAsync(ct).ConfigureAwait(false);

        var allProjectIds = projectIds
            .Concat(secrets.Select(s => s.ProjectId)).Concat(values.Select(v => v.ProjectId))
            .Concat(environments.Select(e => e.ProjectId)).Concat(appTokens.Select(t => t.ProjectId))
            .Distinct().ToList();
        var projects = allProjectIds.Count == 0
            ? new Dictionary<Guid, string>()
            : await db.Projects.AsNoTracking().Where(p => allProjectIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.Name, ct).ConfigureAwait(false);

        foreach (var id in projectIds.Where(projects.ContainsKey))
        {
            Put(["Project", "ApplicationTokens", "ApplicationStatistics"], id, projects[id], null);
        }

        foreach (var s in secrets)
        {
            Put(["SoftwareSecret", "SoftwareSecretVersion"], s.Id, s.Key.Value, projects.GetValueOrDefault(s.ProjectId));
        }

        foreach (var v in values)
        {
            var environment = environments.FirstOrDefault(e => e.Id == v.EnvironmentId)?.Name.Value;
            Put(["SecretValueRotation"], v.Id, environment is null ? v.Key.Value : $"{v.Key.Value} ({environment})", projects.GetValueOrDefault(v.ProjectId));
        }

        foreach (var e in environments.Where(e => environmentIds.Contains(e.Id)))
        {
            Put(["Environment"], e.Id, e.Name.Value, projects.GetValueOrDefault(e.ProjectId));
        }

        foreach (var t in appTokens)
        {
            Put(["SoftwareClientToken"], t.Id, t.Name, projects.GetValueOrDefault(t.ProjectId));
        }

        var agentTokenIds = Ids("AgentToken");
        if (agentTokenIds.Count > 0)
        {
            foreach (var t in await db.AgentTokens.AsNoTracking().Where(t => agentTokenIds.Contains(t.Id)).Select(t => new { t.Id, t.Name }).ToListAsync(ct).ConfigureAwait(false))
            {
                Put(["AgentToken"], t.Id, t.Name, null);
            }
        }

        var requestIds = Ids("RevealRequest");
        if (requestIds.Count > 0)
        {
            foreach (var r in await db.RevealRequests.AsNoTracking().Where(r => requestIds.Contains(r.Id)).Select(r => new { r.Id, r.ItemNameAtRequest }).ToListAsync(ct).ConfigureAwait(false))
            {
                Put(["RevealRequest"], r.Id, r.ItemNameAtRequest, null);
            }
        }

        var groupIds = Ids("Group");
        if (groupIds.Count > 0)
        {
            foreach (var g in await db.Groups.AsNoTracking().Where(g => groupIds.Contains(g.Id)).Select(g => new { g.Id, g.Name }).ToListAsync(ct).ConfigureAwait(false))
            {
                Put(["Group"], g.Id, g.Name, null);
            }
        }

        var defaultEnvironmentIds = Ids("DefaultEnvironment");
        if (defaultEnvironmentIds.Count > 0)
        {
            foreach (var d in await db.TenantDefaultEnvironments.AsNoTracking().Where(d => defaultEnvironmentIds.Contains(d.Id)).Select(d => new { d.Id, d.Name }).ToListAsync(ct).ConfigureAwait(false))
            {
                Put(["DefaultEnvironment"], d.Id, d.Name.Value, null);
            }
        }

        var userIds = Ids("AppUser", "UserAccount");
        if (userIds.Count > 0)
        {
            foreach (var u in await db.Users.AsNoTracking().Where(u => userIds.Contains(u.Id)).Select(u => new { u.Id, u.DisplayName }).ToListAsync(ct).ConfigureAwait(false))
            {
                Put(["AppUser", "UserAccount"], u.Id, u.DisplayName, null);
            }
        }

        return result;
    }

    // --- helpers ---

    /// <summary>The context factory and audit sink of one chain: the circuit's own for the tenant chain, a child scope
    /// without a tenant for the personal chain (row-level security shows that chain only there).</summary>
    private sealed class ChainAccess(AsyncServiceScope? scope, IDbContextFactory<KeywardDbContext> factory, DbAuditSink sink) : IAsyncDisposable
    {
        public IDbContextFactory<KeywardDbContext> Factory { get; } = factory;

        public DbAuditSink Sink { get; } = sink;

        public ValueTask DisposeAsync() => scope?.DisposeAsync() ?? ValueTask.CompletedTask;
    }

    private ChainAccess Chain(Guid userId, bool personalChain)
    {
        if (!personalChain)
        {
            return new ChainAccess(null, dbFactory, audit);
        }

        var scope = PersonalScope(userId);
        return new ChainAccess(
            scope,
            scope.ServiceProvider.GetRequiredService<IDbContextFactory<KeywardDbContext>>(),
            scope.ServiceProvider.GetRequiredService<DbAuditSink>());
    }

    private AsyncServiceScope PersonalScope(Guid userId)
    {
        var scope = scopeFactory.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(userId);
        return scope;
    }

    private static Task<List<Guid>> SubjectsOfAsync(KeywardDbContext db, Guid userId, CancellationToken ct) =>
        DbAuditSubjectDirectory.PseudonymsOfAsync(db, userId, ct);

    private static async Task<(bool IsSystemAdmin, bool IsTenantAdmin)> RolesAsync(KeywardDbContext db, Guid userId, Guid tenantId, CancellationToken ct)
    {
        var isSystemAdmin = await db.Users.AnyAsync(u => u.Id == userId && u.IsSystemAdmin, ct).ConfigureAwait(false);
        var isTenantAdmin = isSystemAdmin || await db.TenantMemberships.AnyAsync(
            m => m.TenantId == tenantId && m.UserId == userId && m.Role == TenantRole.TenantAdmin, ct).ConfigureAwait(false);
        return (isSystemAdmin, isTenantAdmin);
    }

    private static async Task EnsureTenantAdminAsync(KeywardDbContext db, Guid userId, Guid tenantId, CancellationToken ct)
    {
        if (!(await RolesAsync(db, userId, tenantId, ct).ConfigureAwait(false)).IsTenantAdmin)
        {
            throw new UnauthorizedAccessException("This part of the audit trail requires the tenant-admin role.");
        }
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

    // RFC 4180 quoting, plus a leading apostrophe for text a spreadsheet would run as a formula (CSV injection) — the
    // reason and resource names are free text an agent or user wrote.
    internal static string Cell(string value)
    {
        if (value.Length > 0 && value[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
        {
            value = "'" + value;
        }

        return value.IndexOfAny([',', '"', '\r', '\n']) >= 0
            ? "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\""
            : value;
    }
}

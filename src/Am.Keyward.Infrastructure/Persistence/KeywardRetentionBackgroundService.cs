using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Am.Keyward.Infrastructure.Persistence;

/// <summary>Retention periods (section <see cref="SectionName"/>; all optional, safe defaults).</summary>
public sealed class KeywardRetentionOptions
{
    public const string SectionName = "Keyward:Retention";

    /// <summary>Kill-switch for the retention job.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// How long the personal vaults of a deleted account are kept before they are removed for good (feature.md,
    /// «Policies»: 90 days). Floored at 1.
    /// </summary>
    public int PersonalVaultRetentionDays { get; set; } = 90;

    /// <summary>How long decided, consumed or expired reveal requests are kept (days, floored at 1).</summary>
    public int RevealRequestRetentionDays { get; set; } = 30;

    /// <summary>
    /// Version history (decision T2351 A+): how many versions of a vault entry or an application value are kept,
    /// the current one included (default 10; 0 = no limit by count). The current version is never removed.
    /// </summary>
    public int VersionHistoryMaxVersions { get; set; } = 10;

    /// <summary>
    /// Version history: an earlier version is removed once it was REPLACED more than this many days ago (default 365;
    /// 0 = no limit by age). Measured from its replacement, not its creation, so a value that stayed current for years
    /// can still be restored right after it was overwritten. Both limits apply: whichever removes first.
    /// </summary>
    public int VersionHistoryMaxAgeDays { get; set; } = 365;
}

/// <summary>
/// The daily retention job:
/// <list type="bullet">
/// <item>removes the PERSONAL vaults (folders, items, every version) of accounts deleted through
/// <see cref="IKeywardAccountDeletion"/> more than <see cref="KeywardRetentionOptions.PersonalVaultRetentionDays"/> ago
/// and still deleted — conservative reading of feature.md: only an explicit deletion starts the clock, never a plain
/// disable (a disabled user may come back), and enabling the user again cancels it. Team vaults belong to the tenant
/// and are never touched. Each removal is audited on the personal chain as a system action;</item>
/// <item>purges reveal requests older than <see cref="KeywardRetentionOptions.RevealRequestRetentionDays"/> (they are
/// decided or expired within minutes; the audit chain keeps their history);</item>
/// <item>prunes the version history of vault entries and application values (see
/// <see cref="KeywardRetentionOptions.VersionHistoryMaxVersions"/>, <see cref="KeywardRetentionOptions.VersionHistoryMaxAgeDays"/>);
/// the current version is never removed, and each pruned scope gets one audit entry.</item>
/// </list>
/// Best-effort: failures are logged, never crash the host, and are retried on the next run. Runs once per
/// installation (see <see cref="KeywardInstanceLease"/>).
/// </summary>
public sealed class KeywardRetentionBackgroundService(
    IServiceScopeFactory scopeFactory,
    IClock clock,
    IOptions<KeywardRetentionOptions> options,
    ILogger<KeywardRetentionBackgroundService> logger) : BackgroundService
{
    private static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan CheckInterval = TimeSpan.FromHours(24);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled)
        {
            logger.LogInformation("Keyward retention is disabled ({Section}:Enabled = false).", KeywardRetentionOptions.SectionName);
            return;
        }

        try
        {
            await Task.Delay(StartupDelay, stoppingToken).ConfigureAwait(false);
            using var timer = new PeriodicTimer(CheckInterval);
            do
            {
                try
                {
                    await RunOnceAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Keyward retention run failed; it is retried on the next run.");
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // Host shutting down — expected.
        }
    }

    /// <summary>One retention run. Returns how many personal vaults, reveal requests and earlier versions were removed.</summary>
    internal async Task<(int PersonalVaults, int RevealRequests, int Versions)> RunOnceAsync(CancellationToken ct)
    {
        var now = clock.UtcNow;
        var vaults = await PurgePersonalVaultsAsync(now, ct).ConfigureAwait(false);
        var requests = await PurgeRevealRequestsAsync(now, ct).ConfigureAwait(false);
        var versions = await PruneVersionHistoryAsync(now, ct).ConfigureAwait(false);
        if (vaults + requests + versions > 0)
        {
            logger.LogInformation(
                "Keyward retention removed {VaultCount} personal vault(s) of deleted accounts, {RequestCount} old reveal request(s) and {VersionCount} earlier version(s).",
                vaults, requests, versions);
        }

        return (vaults, requests, versions);
    }

    /// <summary>
    /// Prunes earlier versions of vault entries and application values. A version goes when it is not current and
    /// either has <see cref="KeywardRetentionOptions.VersionHistoryMaxVersions"/> or more newer versions, or a newer
    /// version older than <see cref="KeywardRetentionOptions.VersionHistoryMaxAgeDays"/> (it was replaced that long ago).
    /// Discovery reads across tenants under the system read bypass; each delete runs in its own tenant or owner scope.
    /// </summary>
    internal async Task<int> PruneVersionHistoryAsync(DateTimeOffset now, CancellationToken ct)
    {
        var keep = options.Value.VersionHistoryMaxVersions > 0 ? options.Value.VersionHistoryMaxVersions : int.MaxValue;
        var cutoff = options.Value.VersionHistoryMaxAgeDays > 0
            ? now - TimeSpan.FromDays(options.Value.VersionHistoryMaxAgeDays)
            : DateTimeOffset.MinValue;
        if (keep == int.MaxValue && cutoff == DateTimeOffset.MinValue)
        {
            return 0;
        }

        List<Guid> tenantIds;
        List<Guid> ownerIds;
        using (var discovery = scopeFactory.CreateScope())
        {
            discovery.ServiceProvider.GetRequiredService<Tenancy.SystemReadScope>().Enabled = true;
            var db = discovery.ServiceProvider.GetRequiredService<KeywardDbContext>();
            var itemTenants = await db.VaultItemVersions.IgnoreQueryFilters().AsNoTracking()
                .Where(v => v.TenantId != null).Select(v => v.TenantId!.Value).Distinct().ToListAsync(ct).ConfigureAwait(false);
            var valueTenants = await db.SecretVersions.IgnoreQueryFilters().AsNoTracking()
                .Select(v => v.TenantId).Distinct().ToListAsync(ct).ConfigureAwait(false);
            tenantIds = [.. itemTenants.Union(valueTenants)];
            ownerIds = await db.VaultItemVersions.IgnoreQueryFilters().AsNoTracking()
                .Where(v => v.TenantId == null && v.OwnerUserId != null).Select(v => v.OwnerUserId!.Value).Distinct().ToListAsync(ct).ConfigureAwait(false);
        }

        var removed = 0;
        foreach (var tenantId in tenantIds)
        {
            removed += await PruneScopeAsync(tenantId, null, keep, cutoff, ct).ConfigureAwait(false);
        }

        foreach (var ownerId in ownerIds)
        {
            removed += await PruneScopeAsync(null, ownerId, keep, cutoff, ct).ConfigureAwait(false);
        }

        return removed;
    }

    private async Task<int> PruneScopeAsync(Guid? tenantId, Guid? ownerUserId, int keep, DateTimeOffset cutoff, CancellationToken ct)
    {
        try
        {
            using var scope = scopeFactory.CreateScope();
            if (tenantId is { } t)
            {
                scope.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(t);
            }
            else
            {
                scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(ownerUserId!.Value);
            }

            var db = scope.ServiceProvider.GetRequiredService<KeywardDbContext>();
            var items = await db.VaultItemVersions
                .Where(v => tenantId != null ? v.TenantId == tenantId : v.TenantId == null && v.OwnerUserId == ownerUserId)
                .Where(v => !db.VaultItems.Any(i => i.Id == v.VaultItemId && i.CurrentVersionId == v.Id))
                .Where(v => db.VaultItemVersions.Count(o => o.VaultItemId == v.VaultItemId && o.VersionNumber > v.VersionNumber) >= keep
                    || db.VaultItemVersions.Any(o => o.VaultItemId == v.VaultItemId && o.VersionNumber > v.VersionNumber && o.CreatedAt < cutoff))
                .ExecuteDeleteAsync(ct)
                .ConfigureAwait(false);

            var values = 0;
            if (tenantId is not null)
            {
                values = await db.SecretVersions
                    .Where(v => !db.SecretValues.Any(x => x.Id == v.SecretValueId && x.CurrentVersionId == v.Id))
                    .Where(v => db.SecretVersions.Count(o => o.SecretValueId == v.SecretValueId && o.VersionNumber > v.VersionNumber) >= keep
                        || db.SecretVersions.Any(o => o.SecretValueId == v.SecretValueId && o.VersionNumber > v.VersionNumber && o.CreatedAt < cutoff))
                    .ExecuteDeleteAsync(ct)
                    .ConfigureAwait(false);
            }

            if (items + values > 0)
            {
                var audit = scope.ServiceProvider.GetRequiredService<DbAuditSink>();
                await audit.AppendAsync(
                    db, new AuditRequest(tenantId, AuditAction.Delete, "VersionHistory", null, null, $"Retention: {items + values} earlier version(s)"), ct)
                    .ConfigureAwait(false);
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
            }

            return items + values;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Pruning the version history of tenant {TenantId} / owner {OwnerUserId} failed; continuing with the next.", tenantId, ownerUserId);
            return 0;
        }
    }

    private async Task<int> PurgePersonalVaultsAsync(DateTimeOffset now, CancellationToken ct)
    {
        var cutoff = now - TimeSpan.FromDays(Math.Max(options.Value.PersonalVaultRetentionDays, 1));

        // Users are installation-global: discovery needs no scope.
        List<Guid> userIds;
        using (var discovery = scopeFactory.CreateScope())
        {
            var db = discovery.ServiceProvider.GetRequiredService<KeywardDbContext>();
            userIds = await db.Users.AsNoTracking()
                .Where(u => u.DeletedAt != null && u.DeletedAt <= cutoff && u.DisabledAt != null)
                .Select(u => u.Id)
                .ToListAsync(ct)
                .ConfigureAwait(false);
        }

        var removed = 0;
        foreach (var userId in userIds)
        {
            try
            {
                removed += await PurgeUserVaultsAsync(userId, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Removing the personal vaults of deleted user {UserId} failed; continuing with the next.", userId);
            }
        }

        return removed;
    }

    // Personal vaults are isolated per owner (query filter + row-level security on the session user), so the removal
    // runs in that user's scope. Folders, items, versions, agent allowances and reveal requests cascade in the database.
    private async Task<int> PurgeUserVaultsAsync(Guid userId, CancellationToken ct)
    {
        using var scope = scopeFactory.CreateScope();
        scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(userId);
        var db = scope.ServiceProvider.GetRequiredService<KeywardDbContext>();
        var audit = scope.ServiceProvider.GetRequiredService<DbAuditSink>();

        var vaults = await db.Vaults
            .Where(v => v.TenantId == null && v.OwnerUserId == userId)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        if (vaults.Count == 0)
        {
            return 0;
        }

        foreach (var vault in vaults)
        {
            db.Vaults.Remove(vault);
            await audit.AppendAsync(db, new AuditRequest(null, AuditAction.Delete, "Vault", vault.Id, null, "Retention after account deletion"), ct).ConfigureAwait(false);
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return vaults.Count;
    }

    private async Task<int> PurgeRevealRequestsAsync(DateTimeOffset now, CancellationToken ct)
    {
        var cutoff = now - TimeSpan.FromDays(Math.Max(options.Value.RevealRequestRetentionDays, 1));

        // Reveal requests are tenant data (query filter + row-level security), so the purge runs per tenant. Every
        // request belongs to an agent token (cascade), and the token table is installation-global — it lists the
        // tenants that can have any.
        List<Guid> tenantIds;
        using (var discovery = scopeFactory.CreateScope())
        {
            var db = discovery.ServiceProvider.GetRequiredService<KeywardDbContext>();
            tenantIds = await db.AgentTokens.AsNoTracking().Select(t => t.TenantId).Distinct().ToListAsync(ct).ConfigureAwait(false);
        }

        var removed = 0;
        foreach (var tenantId in tenantIds)
        {
            using var scope = scopeFactory.CreateScope();
            scope.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(tenantId);
            var db = scope.ServiceProvider.GetRequiredService<KeywardDbContext>();

            // A request is decided or expired within minutes (RevealRequestLifetime); anything this old is history,
            // whatever its stored status says.
            removed += await db.RevealRequests
                .Where(r => r.CreatedAt < cutoff)
                .ExecuteDeleteAsync(ct)
                .ConfigureAwait(false);
        }

        return removed;
    }
}

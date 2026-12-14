using Am.Keyward.Core.Abstractions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Am.Keyward.Infrastructure.Persistence;

/// <summary>
/// The nightly emergency copy (decision T2352 A+): every half hour it checks whether the configured hour has come and
/// writes one copy per tenant that stored a passphrase and has no copy of today yet — so a server that was down at
/// night catches up when it comes back. Off unless <c>Keyward:EmergencyCopy:Enabled</c> and a directory are set.
/// Best-effort: a failure is logged, audited and mailed by <see cref="EmergencyCopyService"/>, never crashes the host.
/// </summary>
public sealed class EmergencyCopyBackgroundService(
    IServiceScopeFactory scopeFactory,
    IClock clock,
    IOptions<EmergencyCopyOptions> options,
    IOptions<Monitoring.MonitoringOptions> monitoringOptions,
    ILogger<EmergencyCopyBackgroundService> logger) : BackgroundService
{
    private static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled)
        {
            logger.LogInformation("The nightly emergency copy is off ({Section}:Enabled = false).", EmergencyCopyOptions.SectionName);
            return;
        }

        if (string.IsNullOrWhiteSpace(options.Value.Directory))
        {
            logger.LogError("The nightly emergency copy is on but {Section}:Directory is not set — no copy is written.", EmergencyCopyOptions.SectionName);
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
                    logger.LogError(ex, "The nightly emergency copy run failed; it is retried on the next check.");
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // Host shutting down — expected.
        }
    }

    /// <summary>One check: writes the due copies. Returns how many were written.</summary>
    internal async Task<int> RunOnceAsync(CancellationToken ct, bool ignoreHour = false)
    {
        var now = clock.UtcNow;
        var directory = options.Value.Directory!;
        if (!ignoreHour && TimeZoneInfo.ConvertTime(now, monitoringOptions.Value.ResolveTimeZone(logger)).Hour < options.Value.Hour)
        {
            return 0; // not yet time today
        }

        // Discovery across tenants under the trusted read bypass: which tenants stored a passphrase.
        List<(Guid TenantId, string Name)> tenants;
        using (var discovery = scopeFactory.CreateScope())
        {
            discovery.ServiceProvider.GetRequiredService<Tenancy.SystemReadScope>().Enabled = true;
            var db = discovery.ServiceProvider.GetRequiredService<KeywardDbContext>();
            var ids = await db.EmergencyCopySettings.IgnoreQueryFilters().AsNoTracking().Select(s => s.TenantId).ToListAsync(ct).ConfigureAwait(false);
            var names = await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => ids.Contains(t.Id)).ToDictionaryAsync(t => t.Id, t => t.Name, ct).ConfigureAwait(false);
            tenants = [.. ids.Select(id => (id, names.GetValueOrDefault(id, "tenant")))];
        }

        var written = 0;
        foreach (var (tenantId, name) in tenants)
        {
            using var scope = scopeFactory.CreateScope();
            scope.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(tenantId);
            var service = scope.ServiceProvider.GetRequiredService<EmergencyCopyService>();

            if (service.HasCopyOfToday(directory, EmergencyCopyService.FilePrefix(name, tenantId), now))
            {
                continue;
            }

            var result = await service.WriteNightlyAsync(tenantId, ct).ConfigureAwait(false);
            if (result.Written)
            {
                written++;
                logger.LogInformation(
                    "Emergency copy of tenant {TenantId} written: {File} ({Entries} entries, {Values} values; {Deleted} old copies deleted).",
                    tenantId, result.FileName, result.Entries, result.Values, result.Deleted);
            }
        }

        return written;
    }
}

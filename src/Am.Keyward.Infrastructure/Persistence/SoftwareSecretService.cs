using System.Security.Cryptography;
using System.Text;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.Audit;
using Am.Keyward.Core.Domain.Software;
using Am.Keyward.Core.Domain.ValueObjects;
using Microsoft.EntityFrameworkCore;

namespace Am.Keyward.Infrastructure.Persistence;

/// <summary>
/// Walking-skeleton implementation of the software-credentials use case: encrypts a value into the
/// envelope (binding the full logical slot via AAD) and persists it as a new secret version; reads the
/// current version and decrypts. Each operation is audited. Every operation runs on its own short-lived
/// context from the factory (Blazor Server: the scope is the circuit, and concurrent component lifecycles
/// must not share one context); the audit entry is staged on that same context, so audit and business
/// write still commit in one SaveChanges.
/// </summary>
public sealed class SoftwareSecretService(
    IDbContextFactory<KeywardDbContext> dbFactory,
    ISecretBackend backend,
    DbAuditSink audit,
    IClock clock,
    ICurrentTenant tenant,
    ICurrentUser currentUser,
    IKeywardAccessPolicy authorization,
    ISecretReadRecorder readStatistics,
    ICurrentActor actor) : ISoftwareSecretService, ISoftwareSecretReader
{
    private const int AlgVersion = 1;

    // Deliberately readable by every tenant member: environment names only (no key, value or token) — the
    // applications page shows them read-only to members who are no software operator. No management HTTP route maps it.
    public async Task<IReadOnlyList<EnvironmentInfo>> ListEnvironmentsAsync(Guid tenantId, Guid projectId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var environments = await db.RuntimeEnvironments.AsNoTracking()
            .Where(e => e.ProjectId == projectId)
            .OrderBy(e => e.SortOrder).ThenBy(e => e.Name)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        return environments.Select(e => new EnvironmentInfo(e.Id, e.Name.Value)).ToList();
    }

    public async Task RenameEnvironmentAsync(Guid tenantId, Guid projectId, Guid environmentId, string newName, Guid? actorUserId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);

        var environment = await db.RuntimeEnvironments
            .FirstOrDefaultAsync(e => e.Id == environmentId && e.ProjectId == projectId, ct).ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Environment {environmentId} not found.");

        var name = EnvironmentName.Create(newName);
        if (await db.RuntimeEnvironments.AnyAsync(
                e => e.ProjectId == projectId && e.Id != environmentId && e.Name == name, ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException($"Environment '{name}' already exists in this project.");
        }

        environment.Rename(name);
        await audit.AppendAsync(db, new AuditRequest(tenantId, AuditAction.Update, "Environment", environmentId, actorUserId), ct).ConfigureAwait(false);
        await SaveOrConflictAsync(db, $"Environment '{name}' already exists in this project.", ct).ConfigureAwait(false);
    }

    public async Task DeleteEnvironmentAsync(Guid tenantId, Guid projectId, Guid environmentId, Guid? actorUserId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);

        var environment = await db.RuntimeEnvironments
            .FirstOrDefaultAsync(e => e.Id == environmentId && e.ProjectId == projectId, ct).ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Environment {environmentId} not found.");

        // A project must keep at least one environment — secrets and tokens have nowhere to live otherwise.
        if (!await db.RuntimeEnvironments.AnyAsync(e => e.ProjectId == projectId && e.Id != environmentId, ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException("The project's last environment cannot be deleted.");
        }

        // Everything scoped to the environment goes with it: its secret values (versions cascade), its
        // read-statistics rows (no FK to the environment — see SecretReadAccess), and its app tokens (they
        // could never read anything again — the deletion itself stays in the audit chain).
        var values = await db.SecretValues.Where(v => v.EnvironmentId == environmentId).ToListAsync(ct).ConfigureAwait(false);
        db.SecretValues.RemoveRange(values);
        var readAccesses = await db.SecretReadAccesses.Where(r => r.EnvironmentId == environmentId).ToListAsync(ct).ConfigureAwait(false);
        db.SecretReadAccesses.RemoveRange(readAccesses);
        var environmentTokens = await db.SoftwareClientTokens
            .Where(t => t.EnvironmentId == environmentId)
            .ToListAsync(ct).ConfigureAwait(false);
        db.SoftwareClientTokens.RemoveRange(environmentTokens);

        db.RuntimeEnvironments.Remove(environment);

        // Each destroyed credential leaves its own trace in the audit chain, plus the environment entry.
        foreach (var token in environmentTokens)
        {
            await audit.AppendAsync(db, new AuditRequest(tenantId, AuditAction.Delete, "SoftwareClientToken", token.Id, actorUserId), ct).ConfigureAwait(false);
        }

        await audit.AppendAsync(db, new AuditRequest(tenantId, AuditAction.Delete, "Environment", environmentId, actorUserId), ct).ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
    }

    // Managing the software side (environments AND per-environment data/secrets) requires a system admin,
    // a tenant admin, OR a software manager. It gates the mutation paths AND every management read path
    // (ReadAsync by environment name — the management API's GET —, ListSecretsAsync, GetSecretAsync), so a tenant
    // member who is not an operator sees no application data even through a path the UI does not render. A host
    // reading its OWN secrets in-process (KeywardMachineSecrets) runs as a declared system caller. The token-
    // authenticated client READ paths (ReadAsync/ReadOneAsync/ReadAllAsync of ISoftwareSecretReader) stay
    // tenant-scoped: the token is the authorization there.
    private Task EnsureSoftwareOperatorAsync(KeywardDbContext db, Guid tenantId, Guid? actorUserId, CancellationToken ct) =>
        SoftwareOperatorGuard.EnsureOperatorAsync(db, tenantId, actorUserId, currentUser, actor,
            "Managing application data requires the tenant-admin or software-manager role.", ct);

    public async Task AddEnvironmentAsync(Guid tenantId, Guid projectId, string name, Guid? actorUserId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);

        var project = await db.Projects.Include(p => p.Environments)
            .FirstOrDefaultAsync(p => p.Id == projectId, ct).ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Project {projectId} not found.");

        var environmentName = EnvironmentName.Create(name);
        if (project.Environments.Any(e => string.Equals(e.Name.Value, environmentName.Value, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException($"Environment '{environmentName}' already exists in this project.");
        }

        var environment = project.AddEnvironment(Guid.NewGuid(), environmentName, clock.UtcNow);
        db.RuntimeEnvironments.Add(environment); // new child of a tracked aggregate -> mark Added explicitly
        await audit.AppendAsync(db, new AuditRequest(tenantId, AuditAction.Create, "Environment", environment.Id, actorUserId), ct).ConfigureAwait(false);

        // A new environment starts with a pending app token (no secret yet), like at application creation — staged on
        // the same context, so environment and token commit together or not at all.
        await Auth.SoftwareClientTokenService.StagePendingAsync(
            db, audit, clock, tenantId, projectId, project.Name, environment.Id, environment.Name.Value, actorUserId ?? currentUser.UserId, ct)
            .ConfigureAwait(false);
        await SaveOrConflictAsync(db, $"Environment '{environmentName}' already exists in this project.", ct).ConfigureAwait(false);
    }

    public Task<StoredSecretValue> StoreAsync(StoreSoftwareSecretCommand cmd, CancellationToken ct = default) =>
        StoreWithRetryAsync(cmd, auditReason: null, ct);

    private async Task<StoredSecretValue> StoreWithRetryAsync(StoreSoftwareSecretCommand cmd, string? auditReason, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(cmd.Value, nameof(cmd.Value));
        EnsureTenantScope(cmd.TenantId);

        // Without a precondition a store is "last write wins": a concurrent writer that took the same version number,
        // or created the same key first, is no reason to fail — the store is simply repeated on the new state. With a
        // precondition the race is the caller's conflict (SecretValueVersionConflictException).
        //
        // Each round of a race has one winner, so N writers that start together need up to N attempts — and retrying at
        // once only lines the losers up for the next collision. The budget therefore covers a burst of writers, and each
        // retry waits a short, growing, random time so the losers no longer arrive together.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return await StoreOnceAsync(cmd, auditReason, ct).ConfigureAwait(false);
            }
            catch (DbUpdateException ex) when (cmd.Precondition is null)
            {
                if (attempt >= StoreAttempts)
                {
                    throw new SoftwareConflictException(
                        $"The value of '{cmd.Key}' in '{cmd.Environment}' is being changed concurrently; try again.", ex);
                }

                await Task.Delay(StoreRetryDelay(attempt), ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>How often a store without a precondition is tried before a race is reported (see StoreWithRetryAsync).</summary>
    internal const int StoreAttempts = 8;

    /// <summary>The wait after failed attempt <paramref name="attempt"/>: between one and two windows, the window doubling
    /// per attempt from 10 ms up to 320 ms (10–20 ms, 20–40 ms, … 320–640 ms) — under 2 s over all retries.</summary>
    internal static TimeSpan StoreRetryDelay(int attempt)
    {
        var window = 10 << Math.Min(attempt - 1, 5);
        return TimeSpan.FromMilliseconds(window + Random.Shared.Next(window));
    }

    private async Task<StoredSecretValue> StoreOnceAsync(StoreSoftwareSecretCommand cmd, string? auditReason, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, cmd.TenantId, cmd.ActorUserId, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(cmd.ProjectId, Permission.Write, ct).ConfigureAwait(false);

        var environment = await ResolveEnvironmentAsync(db, cmd.ProjectId, cmd.Environment, ct)
            ?? throw new SoftwareResourceNotFoundException($"Environment '{cmd.Environment}' not found in project {cmd.ProjectId}.");

        var key = SecretKey.Create(cmd.Key);

        // The value row only — never the version history: a new version needs the current pointer (precondition,
        // concurrency token) and the next number, which comes from the database (MAX + 1), not from loaded versions.
        var secret = await db.SoftwareSecrets
            .Include(s => s.Values.Where(v => v.EnvironmentId == environment.Id))
            .FirstOrDefaultAsync(s => s.ProjectId == cmd.ProjectId && s.Key == key, ct)
            .ConfigureAwait(false);

        var isNew = secret is null;
        secret ??= NewSecret(cmd.ProjectId, cmd.TenantId, key, cmd.ActorUserId);

        var existingValue = secret.Values.FirstOrDefault(v => v.EnvironmentId == environment.Id);
        if (cmd.Precondition is { } precondition && existingValue?.CurrentVersionId != precondition.ExpectedVersionId)
        {
            throw new SecretValueVersionConflictException(key.Value, environment.Name.Value);
        }

        var nextVersionNumber = existingValue is null
            ? 1
            : (await db.SecretVersions
                .Where(v => v.SecretValueId == existingValue.Id)
                .MaxAsync(v => (int?)v.VersionNumber, ct)
                .ConfigureAwait(false) ?? 0) + 1;

        var valueId = existingValue?.Id ?? Guid.NewGuid();
        var versionId = Guid.NewGuid();

        var aad = Aad.ForSoftwareSecretVersion(cmd.TenantId, cmd.ProjectId, environment.Id, secret.Id, versionId, AlgVersion);
        var plaintext = Encoding.UTF8.GetBytes(cmd.Value);
        EncryptedValue encrypted;
        try
        {
            encrypted = await backend.ProtectAsync(plaintext, aad, ct).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        var secretValue = secret.SetValue(
            valueId, environment.Id, versionId, encrypted, clock.UtcNow, nextVersionNumber, cmd.ActorUserId ?? currentUser.UserId);

        // Keys are app-assigned Guids, so EF's graph state heuristic (IsKeySet) would mis-mark new
        // children as Modified -> a 0-row UPDATE. Mark the genuinely-new entities Added explicitly.
        if (isNew)
        {
            db.SoftwareSecrets.Add(secret);
        }
        else if (existingValue is null)
        {
            db.SecretValues.Add(secretValue);          // new per-environment value (+ its first version)
        }
        else
        {
            db.SecretVersions.Add(secretValue.Current); // new version on an existing per-environment value
        }

        await audit.AppendAsync(
            db, new AuditRequest(cmd.TenantId, AuditAction.Update, "SoftwareSecret", secret.Id, cmd.ActorUserId ?? currentUser.UserId, auditReason), ct)
            .ConfigureAwait(false);
        try
        {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
        catch (DbUpdateException ex) when (cmd.Precondition is not null)
        {
            // A concurrent writer that started from the same version: depending on which statement loses, that
            // surfaces as the concurrency token (CurrentVersionId), the unique (SecretValueId, VersionNumber) or
            // (SoftwareSecretId, EnvironmentId) index, or the unique key of a secret created twice.
            if (await MovedPastAsync(cmd.ProjectId, key, environment.Id, cmd.Precondition.ExpectedVersionId, ex, ct).ConfigureAwait(false))
            {
                throw new SecretValueVersionConflictException(key.Value, environment.Name.Value);
            }

            throw;
        }

        return new StoredSecretValue(secret.Id, environment.Id, secretValue.Current.Id, secretValue.Current.VersionNumber);
    }

    // Decides whether a failed save lost a race: true when the value is no longer at the version the store started
    // from. Anything else is a real failure and propagates unchanged.
    private async Task<bool> MovedPastAsync(
        Guid projectId, SecretKey key, Guid environmentId, Guid? expectedVersionId, DbUpdateException ex, CancellationToken ct)
    {
        if (ex is DbUpdateConcurrencyException)
        {
            return true;
        }

        await using var fresh = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var current = await fresh.SecretValues.AsNoTracking()
            .Where(v => v.EnvironmentId == environmentId
                && fresh.SoftwareSecrets.Any(s => s.Id == v.SoftwareSecretId && s.ProjectId == projectId && s.Key == key))
            .Select(v => v.CurrentVersionId)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
        return current != expectedVersionId;
    }

    public async Task<string?> ReadAsync(ReadSoftwareSecretQuery query, CancellationToken ct = default)
    {
        EnsureTenantScope(query.TenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);

        // A management read hands out a plaintext value: software operators only (or a declared system caller —
        // a host reading its own machine secrets), exactly like every write path. A plain tenant member is refused.
        await EnsureSoftwareOperatorAsync(db, query.TenantId, query.ActorUserId, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(query.ProjectId, Permission.Read, ct).ConfigureAwait(false);

        var environment = await ResolveEnvironmentAsync(db, query.ProjectId, query.Environment, ct).ConfigureAwait(false);
        if (environment is null)
        {
            return null;
        }

        var key = SecretKey.Create(query.Key);
        var secret = await db.SoftwareSecrets
            .AsNoTracking()
            .Include(s => s.Values.Where(v => v.EnvironmentId == environment.Id))
            .FirstOrDefaultAsync(s => s.ProjectId == query.ProjectId && s.Key == key, ct)
            .ConfigureAwait(false);

        var value = secret?.Values.FirstOrDefault(v => v.EnvironmentId == environment.Id);
        if (secret is null || value?.CurrentVersionId is null)
        {
            return null;
        }

        var versions = await LoadCurrentVersionsAsync(db, [value], ct).ConfigureAwait(false);
        var plaintext = await DecryptCurrentAsync(query.TenantId, query.ProjectId, environment.Id, secret.Id, value, versions, ct)
            .ConfigureAwait(false);

        readStatistics.Record(query.TenantId, secret.Id, environment.Id, SecretReadSource.InProcess);
        await audit.AppendAsync(
            db, new AuditRequest(query.TenantId, AuditAction.Read, "SoftwareSecret", secret.Id, query.ActorUserId ?? currentUser.UserId), ct)
            .ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        return plaintext;
    }

    // --- ISoftwareSecretReader: the software-client read path (environment fixed by the token) ---

    public async Task<string?> ReadAsync(
        Guid tenantId, Guid projectId, Guid environmentId, string key, CancellationToken ct = default) =>
        (await ReadOneAsync(tenantId, projectId, environmentId, key, auditRead: false, ct).ConfigureAwait(false)).Value;

    public async Task<SecretReadOutcome> ReadOneAsync(
        Guid tenantId, Guid projectId, Guid environmentId, string key, bool auditRead, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await EnsureAuthorizedAsync(projectId, Permission.Read, ct).ConfigureAwait(false);

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var secretKey = SecretKey.Create(key);
        var secret = await db.SoftwareSecrets
            .AsNoTracking()
            .Include(s => s.Values.Where(v => v.EnvironmentId == environmentId))
            .FirstOrDefaultAsync(s => s.ProjectId == projectId && s.Key == secretKey, ct)
            .ConfigureAwait(false);

        if (secret is null)
        {
            return new SecretReadOutcome(SecretReadStatus.UnknownKey, null);
        }

        var value = secret.Values.FirstOrDefault(v => v.EnvironmentId == environmentId);
        if (value?.CurrentVersionId is null)
        {
            return new SecretReadOutcome(SecretReadStatus.NoValue, null);
        }

        var versions = await LoadCurrentVersionsAsync(db, [value], ct).ConfigureAwait(false);
        var plaintext = await DecryptCurrentAsync(tenantId, projectId, environmentId, secret.Id, value, versions, ct)
            .ConfigureAwait(false);

        // A single-key client read of an APPLICATION is evidenced by the read statistics (per secret, environment
        // and day), not by an audit entry: one entry per read would serialise every client read of the tenant on
        // the audit chain lock, together with every UI change, and grow the chain without bound. The bulk load
        // below still writes one audit entry per load. A token with «audit every read» (scripts, `keyward`) is the
        // exception — low volume, and «who read it, when» is the point (T23 A).
        readStatistics.Record(tenantId, secret.Id, environmentId, SecretReadSource.Client);
        if (auditRead)
        {
            await audit.AppendAsync(db, new AuditRequest(tenantId, AuditAction.Read, "SoftwareSecret", secret.Id, ActorUserId: null), ct)
                .ConfigureAwait(false);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }

        return new SecretReadOutcome(SecretReadStatus.Found, plaintext);
    }

    public async Task<IReadOnlyList<KeyValuePair<string, string>>> ReadAllAsync(
        Guid tenantId, Guid projectId, Guid environmentId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await EnsureAuthorizedAsync(projectId, Permission.Read, ct).ConfigureAwait(false);

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        // Only the token's environment, untracked: the audit entry below is added on its own.
        var secrets = await db.SoftwareSecrets
            .AsNoTracking()
            .Where(s => s.ProjectId == projectId)
            .Include(s => s.Values.Where(v => v.EnvironmentId == environmentId))
            .ToListAsync(ct)
            .ConfigureAwait(false);

        // The current versions of every value in one query — never the version history.
        var versions = await LoadCurrentVersionsAsync(db, secrets.SelectMany(s => s.Values), ct).ConfigureAwait(false);
        var result = new List<KeyValuePair<string, string>>();
        foreach (var secret in secrets)
        {
            var value = secret.Values.FirstOrDefault(v => v.EnvironmentId == environmentId);
            if (value?.CurrentVersionId is null)
            {
                continue;
            }

            var plaintext = await DecryptCurrentAsync(tenantId, projectId, environmentId, secret.Id, value, versions, ct)
                .ConfigureAwait(false);
            result.Add(new KeyValuePair<string, string>(secret.Key.Value, plaintext));
            readStatistics.Record(tenantId, secret.Id, environmentId, SecretReadSource.Client);
        }

        await audit.AppendAsync(
            db, new AuditRequest(tenantId, AuditAction.Read, "SoftwareSecret", null, ActorUserId: null), ct)
            .ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        return result;
    }

    // The current version of each value by its pointer, in ONE query — reads never load a value's version history.
    private static async Task<Dictionary<Guid, EncryptedValue>> LoadCurrentVersionsAsync(
        KeywardDbContext db, IEnumerable<SecretValue> values, CancellationToken ct)
    {
        var ids = values.Where(v => v.CurrentVersionId is not null).Select(v => v.CurrentVersionId!.Value).Distinct().ToList();
        if (ids.Count == 0)
        {
            return [];
        }

        return await db.SecretVersions.AsNoTracking()
            .Where(x => ids.Contains(x.Id))
            .ToDictionaryAsync(x => x.Id, x => x.Encrypted, ct)
            .ConfigureAwait(false);
    }

    private async Task<string> DecryptCurrentAsync(
        Guid tenantId, Guid projectId, Guid environmentId, Guid secretId, SecretValue value,
        IReadOnlyDictionary<Guid, EncryptedValue> currentVersions, CancellationToken ct)
    {
        var versionId = value.CurrentVersionId
            ?? throw new InvalidOperationException("Secret value has no current version.");
        var encrypted = currentVersions.GetValueOrDefault(versionId)
            ?? throw new InvalidOperationException($"The current version {versionId} of a secret value is missing.");
        var aad = Aad.ForSoftwareSecretVersion(tenantId, projectId, environmentId, secretId, versionId, AlgVersion);
        var plaintext = await backend.UnprotectAsync(encrypted, aad, ct).ConfigureAwait(false);
        try
        {
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            // The string cannot be wiped, but the buffer it came from need not linger until the GC reuses it.
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    // --- management surface (list / view / delete by key) ---

    public async Task<IReadOnlyList<SoftwareSecretSummary>> ListSecretsAsync(Guid tenantId, Guid projectId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await EnsureAuthorizedAsync(projectId, Permission.Read, ct).ConfigureAwait(false);

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId: null, ct).ConfigureAwait(false);
        var envs = await db.RuntimeEnvironments
            .Where(e => e.ProjectId == projectId)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        var envNames = envs.ToDictionary(e => e.Id, e => e.Name.Value);
        // (SortOrder, canonical rank) so an all-zero SortOrder still yields Development/Test/Production
        // rather than the alphabet — see EnvironmentOrder.
        var envOrder = envs.ToDictionary(e => e.Id, e => (e.SortOrder, EnvironmentOrder.CanonicalRank(e.Name.Value)));

        var secrets = await db.SoftwareSecrets
            .AsNoTracking()
            .Where(s => s.ProjectId == projectId)
            .Include(s => s.Values)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        return secrets
            .Select(s => new SoftwareSecretSummary(
                s.Key.Value,
                s.Values.Where(v => v.CurrentVersionId != null)
                    .OrderBy(v => envOrder.GetValueOrDefault(v.EnvironmentId, (int.MaxValue, int.MaxValue)))
                    .ThenBy(v => envNames.GetValueOrDefault(v.EnvironmentId, "?"))
                    .Select(v => envNames.GetValueOrDefault(v.EnvironmentId, "?"))
                    .ToList()))
            .OrderBy(s => s.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<SoftwareSecretDetail?> GetSecretAsync(Guid tenantId, Guid projectId, string key, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await EnsureAuthorizedAsync(projectId, Permission.Read, ct).ConfigureAwait(false);

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId: null, ct).ConfigureAwait(false);
        var secretKey = SecretKey.Create(key);
        var environments = await db.RuntimeEnvironments
            .Where(e => e.ProjectId == projectId)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var secret = await db.SoftwareSecrets
            .AsNoTracking()
            .Include(s => s.Values)
            .FirstOrDefaultAsync(s => s.ProjectId == projectId && s.Key == secretKey, ct)
            .ConfigureAwait(false);
        if (secret is null)
        {
            return null;
        }

        // Read statistics (last read at/via, total count) — shown per environment so the management view
        // answers "is this secret still used?". A view like this one deliberately does not count as a read.
        var readAccesses = await db.SecretReadAccesses.AsNoTracking()
            .Where(r => r.SoftwareSecretId == secret.Id)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var versions = await LoadCurrentVersionsAsync(db, secret.Values, ct).ConfigureAwait(false);
        var values = new List<SecretEnvironmentValue>();
        foreach (var environment in environments
            .OrderBy(e => e.SortOrder)
            .ThenBy(e => EnvironmentOrder.CanonicalRank(e.Name.Value))
            .ThenBy(e => e.Name.Value, StringComparer.OrdinalIgnoreCase))
        {
            var read = readAccesses.FirstOrDefault(r => r.EnvironmentId == environment.Id);
            var value = secret.Values.FirstOrDefault(v => v.EnvironmentId == environment.Id);
            // A value row can exist WITHOUT a version — it then carries only the rotation metadata (see
            // SoftwareSecret.EnsureValue), so the date/note are read from it either way.
            if (value?.CurrentVersionId is null)
            {
                values.Add(new SecretEnvironmentValue(
                    environment.Name.Value, false, null, read?.LastReadAt, read?.LastReadSource.ToString(), read?.ReadCount ?? 0,
                    value?.ExpiresAt, value?.Note ?? ""));
                continue;
            }

            var plaintext = await DecryptCurrentAsync(tenantId, projectId, environment.Id, secret.Id, value, versions, ct).ConfigureAwait(false);
            values.Add(new SecretEnvironmentValue(
                environment.Name.Value, true, plaintext, read?.LastReadAt, read?.LastReadSource.ToString(), read?.ReadCount ?? 0,
                value.ExpiresAt, value.Note));
        }

        await audit.AppendAsync(db, new AuditRequest(tenantId, AuditAction.Read, "SoftwareSecret", secret.Id, currentUser.UserId), ct).ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        return new SoftwareSecretDetail(secret.Key.Value, values);
    }

    // --- version history (decision T2351 A+) ---

    public async Task<IReadOnlyList<VersionHistoryEntry>> GetValueHistoryAsync(
        Guid tenantId, Guid projectId, string key, string environment, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId: null, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(projectId, Permission.Read, ct).ConfigureAwait(false);

        var slot = await ResolveValueSlotAsync(db, projectId, key, environment, ct).ConfigureAwait(false);
        if (slot.Value is null)
        {
            return [];
        }

        var versions = await db.SecretVersions.AsNoTracking()
            .Where(v => v.SecretValueId == slot.Value.Id)
            .OrderBy(v => v.VersionNumber)
            .ToListAsync(ct).ConfigureAwait(false);
        var names = await VaultService.UserNamesAsync(db, versions.Select(v => v.CreatedBy), ct).ConfigureAwait(false);

        var entries = new List<VersionHistoryEntry>(versions.Count);
        string? previous = null;
        foreach (var version in versions)
        {
            var value = await DecryptVersionAsync(tenantId, projectId, slot, version, ct).ConfigureAwait(false);
            entries.Add(new VersionHistoryEntry(
                version.VersionNumber,
                version.CreatedAt,
                version.CreatedBy is { } by ? names.GetValueOrDefault(by) : null,
                version.Id == slot.Value.CurrentVersionId,
                previous is null ? null : string.Equals(previous, value, StringComparison.Ordinal) ? [] : [VersionField.Value]));
            previous = value;
        }

        entries.Reverse();
        return entries;
    }

    public async Task<SecretVersionContent> GetValueVersionAsync(
        Guid tenantId, Guid projectId, string key, string environment, int versionNumber, Guid? actorUserId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(projectId, Permission.Read, ct).ConfigureAwait(false);

        var slot = await ResolveValueSlotAsync(db, projectId, key, environment, ct).ConfigureAwait(false);
        var version = await FindVersionAsync(db, slot, versionNumber, ct).ConfigureAwait(false);
        var value = await DecryptVersionAsync(tenantId, projectId, slot, version, ct).ConfigureAwait(false);

        await audit.AppendAsync(
            db,
            new AuditRequest(tenantId, AuditAction.Read, "SoftwareSecretVersion", slot.Secret.Id, actorUserId ?? currentUser.UserId,
                $"{slot.Environment.Name.Value} v{versionNumber}"),
            ct).ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return new SecretVersionContent(slot.Secret.Key.Value, slot.Environment.Name.Value, version.VersionNumber, version.CreatedAt, value);
    }

    public async Task<StoredSecretValue> RestoreValueVersionAsync(
        Guid tenantId, Guid projectId, string key, string environment, int versionNumber, Guid? actorUserId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        string value;
        Guid? currentVersionId;
        string environmentName;
        await using (var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false))
        {
            await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);
            await EnsureAuthorizedAsync(projectId, Permission.Write, ct).ConfigureAwait(false);
            var slot = await ResolveValueSlotAsync(db, projectId, key, environment, ct).ConfigureAwait(false);
            var version = await FindVersionAsync(db, slot, versionNumber, ct).ConfigureAwait(false);
            currentVersionId = slot.Value!.CurrentVersionId;
            if (version.Id == currentVersionId)
            {
                return new StoredSecretValue(slot.Secret.Id, slot.Environment.Id, version.Id, version.VersionNumber); // already current
            }

            value = await DecryptVersionAsync(tenantId, projectId, slot, version, ct).ConfigureAwait(false);
            environmentName = slot.Environment.Name.Value;
        }

        // Stored like any new value (encrypted anew for the new version), but only while nobody changed it meanwhile.
        return await StoreWithRetryAsync(
            new StoreSoftwareSecretCommand(tenantId, projectId, environment, key, value, actorUserId, new SecretValuePrecondition(currentVersionId)),
            $"{environmentName}: Restored v{versionNumber}",
            ct).ConfigureAwait(false);
    }

    private sealed record ValueSlot(SoftwareSecret Secret, RuntimeEnvironment Environment, SecretValue? Value);

    private static async Task<ValueSlot> ResolveValueSlotAsync(
        KeywardDbContext db, Guid projectId, string key, string environment, CancellationToken ct)
    {
        var secretKey = SecretKey.Create(key);
        var secret = await db.SoftwareSecrets.AsNoTracking()
            .Include(s => s.Values)
            .FirstOrDefaultAsync(s => s.ProjectId == projectId && s.Key == secretKey, ct).ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Key '{key}' not found in project {projectId}.");
        var env = await ResolveEnvironmentAsync(db, projectId, environment, ct).ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Environment '{environment}' not found in project {projectId}.");
        return new ValueSlot(secret, env, secret.Values.FirstOrDefault(v => v.EnvironmentId == env.Id));
    }

    private static async Task<SecretVersion> FindVersionAsync(KeywardDbContext db, ValueSlot slot, int versionNumber, CancellationToken ct)
    {
        if (slot.Value is null)
        {
            throw new VersionNotFoundException(versionNumber);
        }

        return await db.SecretVersions.AsNoTracking()
            .FirstOrDefaultAsync(v => v.SecretValueId == slot.Value.Id && v.VersionNumber == versionNumber, ct).ConfigureAwait(false)
            ?? throw new VersionNotFoundException(versionNumber);
    }

    private async Task<string> DecryptVersionAsync(Guid tenantId, Guid projectId, ValueSlot slot, SecretVersion version, CancellationToken ct)
    {
        var aad = Aad.ForSoftwareSecretVersion(tenantId, projectId, slot.Environment.Id, slot.Secret.Id, version.Id, AlgVersion);
        var plaintext = await backend.UnprotectAsync(version.Encrypted, aad, ct).ConfigureAwait(false);
        try
        {
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public async Task RecordValueAccessAsync(
        Guid tenantId, Guid projectId, string key, string environment, AuditAction action, Guid? actorUserId, CancellationToken ct = default)
    {
        if (action is not (AuditAction.Show or AuditAction.Copy))
        {
            throw new ArgumentException("Only Show and Copy are recorded as a value access.", nameof(action));
        }

        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(projectId, Permission.Read, ct).ConfigureAwait(false);

        var secretKey = SecretKey.Create(key);
        var secretId = await db.SoftwareSecrets.AsNoTracking()
            .Where(s => s.ProjectId == projectId && s.Key == secretKey)
            .Select(s => (Guid?)s.Id)
            .FirstOrDefaultAsync(ct).ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Key '{key}' not found in project {projectId}.");
        var env = await ResolveEnvironmentAsync(db, projectId, environment, ct).ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Environment '{environment}' not found in project {projectId}.");

        await audit.AppendAsync(
            db, new AuditRequest(tenantId, action, "SoftwareSecret", secretId, actorUserId ?? currentUser.UserId, env.Name.Value), ct)
            .ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
    }

    public async Task RenameSecretAsync(
        Guid tenantId, Guid projectId, string key, string newKey, Guid? actorUserId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(projectId, Permission.Write, ct).ConfigureAwait(false);

        var currentKey = SecretKey.Create(key);
        var targetKey = SecretKey.Create(newKey);

        var secret = await db.SoftwareSecrets
            .FirstOrDefaultAsync(s => s.ProjectId == projectId && s.Key == currentKey, ct)
            .ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Secret '{currentKey}' not found in project {projectId}.");

        if (currentKey == targetKey)
        {
            return;
        }

        // One key per project — the unique index would reject it anyway; fail with a usable message first.
        // Compared case-insensitively to match how the UI de-duplicates keys.
        var conflicting = await db.SoftwareSecrets
            .Where(s => s.ProjectId == projectId && s.Id != secret.Id)
            .Select(s => s.Key)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        if (conflicting.Any(k => string.Equals(k.Value, targetKey.Value, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException($"The key '{targetKey}' already exists in this project.");
        }

        // Values and versions stay as they are: the envelope AAD binds tenant/project/environment/secret/
        // version IDs, never the key — so nothing has to be re-encrypted.
        secret.Rename(targetKey);
        await audit.AppendAsync(
            db, new AuditRequest(tenantId, AuditAction.Update, "SoftwareSecret", secret.Id, actorUserId ?? currentUser.UserId), ct)
            .ConfigureAwait(false);
        await SaveOrConflictAsync(db, $"The key '{targetKey}' already exists in this project.", ct).ConfigureAwait(false);
    }

    public async Task DeleteSecretAsync(Guid tenantId, Guid projectId, string key, Guid? actorUserId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(projectId, Permission.Write, ct).ConfigureAwait(false);

        var secretKey = SecretKey.Create(key);
        var secret = await db.SoftwareSecrets
            .FirstOrDefaultAsync(s => s.ProjectId == projectId && s.Key == secretKey, ct)
            .ConfigureAwait(false);
        if (secret is null)
        {
            return;
        }

        db.SoftwareSecrets.Remove(secret); // values + versions cascade
        await audit.AppendAsync(db, new AuditRequest(tenantId, AuditAction.Delete, "SoftwareSecret", secret.Id, actorUserId ?? currentUser.UserId), ct).ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
    }

    public async Task<bool> CreateSecretAsync(Guid tenantId, Guid projectId, string key, Guid? actorUserId, CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(projectId, Permission.Write, ct).ConfigureAwait(false);

        var secretKey = SecretKey.Create(key);

        // Compared case-insensitively to match how the UI de-duplicates keys (and the rename guard above).
        var existingKeys = await db.SoftwareSecrets
            .Where(s => s.ProjectId == projectId)
            .Select(s => s.Key)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        if (existingKeys.Any(k => string.Equals(k.Value, secretKey.Value, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        // The key exists without a SecretValue in any environment: it lists with zero environments, the
        // client read paths simply don't deliver it, and values are set later per environment as usual.
        var secret = NewSecret(projectId, tenantId, secretKey, actorUserId);
        db.SoftwareSecrets.Add(secret);
        await audit.AppendAsync(db, new AuditRequest(tenantId, AuditAction.Create, "SoftwareSecret", secret.Id, actorUserId ?? currentUser.UserId), ct).ConfigureAwait(false);
        try
        {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
        catch (DbUpdateException)
        {
            if (await KeyExistsAsync(projectId, secretKey, ct).ConfigureAwait(false))
            {
                return false; // a concurrent create of the same key won the unique index: "already exists", as above
            }

            throw;
        }

        return true;
    }

    public async Task SetValueRotationAsync(
        Guid tenantId,
        Guid projectId,
        string key,
        string environment,
        DateTimeOffset? expiresAt,
        string? note,
        Guid? actorUserId,
        CancellationToken ct = default)
    {
        EnsureTenantScope(tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureSoftwareOperatorAsync(db, tenantId, actorUserId, ct).ConfigureAwait(false);
        await EnsureAuthorizedAsync(projectId, Permission.Write, ct).ConfigureAwait(false);

        var secretKey = SecretKey.Create(key);
        var runtimeEnvironment = await ResolveEnvironmentAsync(db, projectId, environment, ct).ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Environment '{environment}' does not exist in this application.");

        var secret = await db.SoftwareSecrets
            .Include(s => s.Values)
            .FirstOrDefaultAsync(s => s.ProjectId == projectId && s.Key == secretKey, ct)
            .ConfigureAwait(false)
            ?? throw new SoftwareResourceNotFoundException($"Secret '{key}' does not exist in this application.");

        // Deliberately creates the value row when the environment has none yet: the rotation note is most
        // valuable BEFORE a value exists ("this is where you get it"). The row stays value-less, which every
        // reader already treats as "no value".
        var existingValue = secret.Values.FirstOrDefault(v => v.EnvironmentId == runtimeEnvironment.Id);
        var value = secret.EnsureValue(Guid.NewGuid(), runtimeEnvironment.Id);
        value.SetRotationMetadata(expiresAt, note);

        // Keys are app-assigned Guids, so EF's graph heuristic (IsKeySet) would mark this new child of a
        // tracked aggregate as Modified -> a 0-row UPDATE. Mark it Added explicitly (same as StoreAsync).
        if (existingValue is null)
        {
            db.SecretValues.Add(value);
        }

        await audit.AppendAsync(
            db,
            new AuditRequest(tenantId, AuditAction.Update, "SecretValueRotation", value.Id, actorUserId ?? currentUser.UserId),
            ct).ConfigureAwait(false);
        await SaveOrConflictAsync(db, $"The rotation date of '{key}' in '{environment}' was changed concurrently; try again.", ct).ConfigureAwait(false);
    }

    // A unique index or concurrency token lost to a concurrent writer (UI double submit, two operators) is a conflict
    // (409), not a server error.
    private static async Task SaveOrConflictAsync(KeywardDbContext db, string conflictMessage, CancellationToken ct)
    {
        try
        {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
        catch (DbUpdateException ex)
        {
            throw new SoftwareConflictException(conflictMessage, ex);
        }
    }

    // On a fresh context: the failed one still holds the rejected changes.
    private async Task<bool> KeyExistsAsync(Guid projectId, SecretKey key, CancellationToken ct)
    {
        await using var fresh = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        return await fresh.SoftwareSecrets.AsNoTracking().AnyAsync(s => s.ProjectId == projectId && s.Key == key, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Server-authoritative tenant gate: the command's tenant must match the ambient scope set by the
    /// host edge (route/circuit). This is the central application-level cross-tenant check, backed in
    /// depth by the EF tenant query filter and SQL Server row-level security.
    /// </summary>
    private void EnsureTenantScope(Guid requestedTenantId)
    {
        if (tenant.TenantId != requestedTenantId)
        {
            throw new UnauthorizedAccessException(
                "Tenant scope mismatch: the request's tenant does not match the authenticated scope.");
        }
    }

    /// <summary>
    /// Routes the resource access decision through the central <see cref="IKeywardAccessPolicy"/>, which
    /// confirms the project's true owning tenant matches the current scope (catching a "right scope,
    /// foreign project" attempt even if the query filter were bypassed).
    /// </summary>
    // A key an agent token creates remembers that token, which may then rename or delete it while it is empty.
    private SoftwareSecret NewSecret(Guid projectId, Guid tenantId, SecretKey key, Guid? actorUserId)
    {
        var secret = new SoftwareSecret(Guid.NewGuid(), projectId, tenantId, key, actorUserId, clock.UtcNow);
        if (actor is { Kind: ActorKind.Agent, TokenId: { } agentTokenId })
        {
            secret.MarkCreatedByAgent(agentTokenId);
        }

        return secret;
    }

    private async Task EnsureAuthorizedAsync(Guid projectId, Permission action, CancellationToken ct)
    {
        var allowed = await authorization
            .IsAllowedAsync(currentUser.UserId, new GrantScope(GrantScopeKind.Project, projectId), action, ct)
            .ConfigureAwait(false);
        if (!allowed)
        {
            throw new UnauthorizedAccessException($"Not authorized to {action} project {projectId}.");
        }
    }

    private static async Task<RuntimeEnvironment?> ResolveEnvironmentAsync(
        KeywardDbContext db, Guid projectId, string environment, CancellationToken ct)
    {
        var name = EnvironmentName.Create(environment);
        return await db.RuntimeEnvironments
            .FirstOrDefaultAsync(e => e.ProjectId == projectId && e.Name == name, ct)
            .ConfigureAwait(false);
    }
}

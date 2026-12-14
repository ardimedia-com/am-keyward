using Am.Keyward.Core.Domain.Software;

namespace Am.Keyward.Core.Application;

/// <summary>
/// The hot-path side of per-secret read statistics: called on every successful software read of a secret
/// value (client API and in-process — never on management views), so it must be in-memory, non-blocking
/// and infallible. A background flush upserts the accumulated last-read/count per (secret, environment).
/// </summary>
public interface ISecretReadRecorder
{
    void Record(Guid tenantId, Guid secretId, Guid environmentId, SecretReadSource source);
}

/// <summary>
/// Stores (creates or versions) a software secret's value for one project environment. With a
/// <see cref="Precondition"/> the store only happens while the value is still at the expected version.
/// </summary>
public sealed record StoreSoftwareSecretCommand(
    Guid TenantId,
    Guid ProjectId,
    string Environment,
    string Key,
    string Value,
    Guid? ActorUserId,
    SecretValuePrecondition? Precondition = null);

/// <summary>
/// Optimistic concurrency for a store: the environment's value must still be at <see cref="ExpectedVersionId"/>;
/// null means it must hold no value yet. A mismatch — also one that happens during the save — throws
/// <see cref="SecretValueVersionConflictException"/>.
/// </summary>
public sealed record SecretValuePrecondition(Guid? ExpectedVersionId);

/// <summary>The version a store produced. Never carries the value.</summary>
public sealed record StoredSecretValue(Guid SecretId, Guid EnvironmentId, Guid VersionId, int VersionNumber);

public sealed class SecretValueVersionConflictException(string key, string environment)
    : InvalidOperationException($"The value of '{key}' in '{environment}' was changed in the meantime; read it again and reapply the change.");

/// <summary>
/// An application, environment, key or app token addressed by a software-management call does not exist (in the
/// caller's tenant). Derives from <see cref="InvalidOperationException"/>, which these paths threw before, so existing
/// handlers keep working; an HTTP edge maps it to 404.
/// </summary>
public sealed class SoftwareResourceNotFoundException(string message) : InvalidOperationException(message);

/// <summary>
/// A software-management change lost a race with a concurrent writer (a unique name or key, or a value taken in the
/// meantime) — what used to surface as a raw database update error. The up-front checks («already exists», «last
/// environment») keep throwing <see cref="InvalidOperationException"/>, from which this derives; an HTTP edge maps
/// both to 409.
/// </summary>
public sealed class SoftwareConflictException(string message, Exception? innerException = null)
    : InvalidOperationException(message, innerException);

/// <summary>Reads the current value of a software secret for one project environment.</summary>
public sealed record ReadSoftwareSecretQuery(
    Guid TenantId,
    Guid ProjectId,
    string Environment,
    string Key,
    Guid? ActorUserId);

/// <summary>A software secret (one key in a project) and which environments currently hold a value.</summary>
public sealed record SoftwareSecretSummary(string Key, IReadOnlyList<string> EnvironmentsWithValue);

/// <summary>One project environment (id + display name).</summary>
public sealed record EnvironmentInfo(Guid Id, string Name);

/// <summary>
/// One environment's current value for a secret (Value is null when that environment has none), plus its
/// read statistics: when software last read it (null = never), via which source ("InProcess" | "Client",
/// the <see cref="SecretReadSource"/> name), and how many reads in total. Management views don't count.
/// <para>
/// <paramref name="ExpiresAt"/> and <paramref name="Note"/> are the rotation metadata: when this value is
/// due for renewal (advisory — it never blocks a read) and how a new one is obtained. Both can be set for an
/// environment that has no value yet.
/// </para>
/// </summary>
public sealed record SecretEnvironmentValue(
    string Environment,
    bool HasValue,
    string? Value,
    DateTimeOffset? LastReadAt = null,
    string? LastReadVia = null,
    long ReadCount = 0,
    DateTimeOffset? ExpiresAt = null,
    string Note = "")
{
    /// <summary>
    /// The rotation date as the calendar date the user entered — present this, not <see cref="ExpiresAt"/> converted
    /// into a time zone (the stored instant is the end of that day in UTC). See <see cref="SecretValue.CalendarDate"/>.
    /// </summary>
    public DateOnly? ExpiresOn => ExpiresAt is { } expiresAt ? SecretValue.CalendarDate(expiresAt) : null;
}

/// <summary>A secret with its current value in every project environment (for the management view).</summary>
public sealed record SoftwareSecretDetail(string Key, IReadOnlyList<SecretEnvironmentValue> Environments);

/// <summary>Application service for the software-credentials use case (encrypt-and-store / read-and-decrypt).</summary>
public interface ISoftwareSecretService
{
    Task<StoredSecretValue> StoreAsync(StoreSoftwareSecretCommand command, CancellationToken ct = default);

    Task<string?> ReadAsync(ReadSoftwareSecretQuery query, CancellationToken ct = default);

    /// <summary>Lists the secrets (keys) in a project and which environments hold a value.</summary>
    Task<IReadOnlyList<SoftwareSecretSummary>> ListSecretsAsync(Guid tenantId, Guid projectId, CancellationToken ct = default);

    /// <summary>One secret with its decrypted value in every project environment (null if the key is absent).</summary>
    Task<SoftwareSecretDetail?> GetSecretAsync(Guid tenantId, Guid projectId, string key, CancellationToken ct = default);

    /// <summary>The project's environments, sorted by name.</summary>
    Task<IReadOnlyList<EnvironmentInfo>> ListEnvironmentsAsync(Guid tenantId, Guid projectId, CancellationToken ct = default);

    /// <summary>
    /// Adds an environment to the project. Like every environment mutation, this is for tenant admins /
    /// system admins only — it changes what every secret and client token of the project offers.
    /// </summary>
    Task AddEnvironmentAsync(Guid tenantId, Guid projectId, string name, Guid? actorUserId, CancellationToken ct = default);

    /// <summary>Renames an environment; values and tokens follow automatically (they bind by id).</summary>
    Task RenameEnvironmentAsync(Guid tenantId, Guid projectId, Guid environmentId, string newName, Guid? actorUserId, CancellationToken ct = default);

    /// <summary>
    /// Deletes an environment: its secret VALUES are deleted and client tokens scoped to it are REVOKED.
    /// The project's last environment cannot be deleted.
    /// </summary>
    Task DeleteEnvironmentAsync(Guid tenantId, Guid projectId, Guid environmentId, Guid? actorUserId, CancellationToken ct = default);

    /// <summary>
    /// Renames a secret's key. The stored values and their version chain are untouched (the envelope binds
    /// the secret's ID, not its key), but deployed software reading by the OLD key stops finding it — the
    /// caller is expected to warn about that.
    /// </summary>
    Task RenameSecretAsync(Guid tenantId, Guid projectId, string key, string newKey, Guid? actorUserId, CancellationToken ct = default);

    /// <summary>Deletes a secret (its values in all environments) by key.</summary>
    Task DeleteSecretAsync(Guid tenantId, Guid projectId, string key, Guid? actorUserId, CancellationToken ct = default);

    /// <summary>
    /// Sets the rotation metadata of ONE (secret, environment) pair: the advisory expiry date (null clears
    /// it) and the note describing how a new value is obtained (null/empty clears it). Works for an
    /// environment that holds no value yet — the note is most useful before the first value exists. Never
    /// touches the stored value, and an expired value stays readable by design.
    /// </summary>
    Task SetValueRotationAsync(
        Guid tenantId,
        Guid projectId,
        string key,
        string environment,
        DateTimeOffset? expiresAt,
        string? note,
        Guid? actorUserId,
        CancellationToken ct = default);

    /// <summary>
    /// Creates a secret KEY with no value in any environment yet (import / prepare-first workflows —
    /// values are set later per environment). Returns false when the key already exists in the project;
    /// nothing is changed then.
    /// </summary>
    Task<bool> CreateSecretAsync(Guid tenantId, Guid projectId, string key, Guid? actorUserId, CancellationToken ct = default);

    /// <summary>
    /// Records that a person showed (<see cref="Domain.AuditAction.Show"/>) or copied (<see cref="Domain.AuditAction.Copy"/>)
    /// one environment's value in the browser (decision T2350 A+). The entry names the secret; its Reason names the
    /// environment. Same rights as a management read; decrypts nothing.
    /// </summary>
    /// <summary>The kept versions of one environment's value, newest first, without values (decision T2351 A+). Same
    /// rights as a management read.</summary>
    Task<IReadOnlyList<VersionHistoryEntry>> GetValueHistoryAsync(
        Guid tenantId, Guid projectId, string key, string environment, CancellationToken ct = default);

    /// <summary>One earlier version of a value, decrypted for viewing; audited as Read of «SoftwareSecretVersion» with
    /// «{environment} v{number}». Throws <see cref="VersionNotFoundException"/> for a pruned number.</summary>
    Task<SecretVersionContent> GetValueVersionAsync(
        Guid tenantId, Guid projectId, string key, string environment, int versionNumber, Guid? actorUserId, CancellationToken ct = default);

    /// <summary>Restores an earlier version as a new current version; audited as Update with «{environment}: Restored
    /// v{number}». Same rights as storing a value.</summary>
    Task<StoredSecretValue> RestoreValueVersionAsync(
        Guid tenantId, Guid projectId, string key, string environment, int versionNumber, Guid? actorUserId, CancellationToken ct = default);

    Task RecordValueAccessAsync(
        Guid tenantId, Guid projectId, string key, string environment, Domain.AuditAction action, Guid? actorUserId, CancellationToken ct = default);
}

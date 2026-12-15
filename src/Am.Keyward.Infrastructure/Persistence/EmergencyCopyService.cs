using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.EmergencyCopy;
using Am.Keyward.Core.Domain.Identity;
using Am.Keyward.Infrastructure.Kdbx;
using Am.Keyward.Infrastructure.Monitoring;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Am.Keyward.Infrastructure.Persistence;

/// <summary>The emergency copy (section <see cref="SectionName"/>; decision T2352 A+).</summary>
public sealed class EmergencyCopyOptions
{
    public const string SectionName = "Keyward:EmergencyCopy";

    /// <summary>Runs the nightly copy. Off by default: it needs <see cref="Directory"/> and a passphrase per tenant.</summary>
    public bool Enabled { get; set; }

    /// <summary>Where the nightly copies are written, e.g. a share on the NAS (<c>\\svrarc01\keyward-copies</c>). Keep
    /// it apart from the database backup and from the KEK — the copy is the way back when both are gone.</summary>
    public string? Directory { get; set; }

    /// <summary>From which hour (installation time zone, <c>Keyward:Monitoring:TimeZone</c>) a day's copy is written.</summary>
    public int Hour { get; set; } = 2;

    /// <summary>How many nightly copies per tenant are kept (older ones are deleted). Floored at 1.</summary>
    public int KeepCopies { get; set; } = 14;

    /// <summary>Which environments' application values go into a copy; empty = all.</summary>
    public List<string> Environments { get; set; } = ["Production"];

    /// <summary>AES-KDF rounds of the KDBX file (decision T2420 A). More rounds slow down guessing the passphrase and
    /// opening the file alike.</summary>
    public ulong AesKdfRounds { get; set; } = KdbxWriter.DefaultAesKdfRounds;
}

/// <summary>The result of one nightly copy for one tenant.</summary>
internal sealed record EmergencyCopyNightlyResult(bool Written, string? FileName, int Entries, int Values, int Deleted, string? Error);

/// <summary>
/// Builds the emergency copy (decision T2352 A+): every TEAM vault of the tenant (folders as groups) and the
/// application values of the configured environments, as a KDBX 4 file under a passphrase of its own. Reads the
/// stored data directly in the tenant's scope — a tenant admin need not hold a grant on every vault, which is the point
/// of a copy for the day Keyward is gone. Personal vaults are never included. Each file is opened again before it
/// counts as written; each copy is audited, and the tenant admins are told about downloads and failed nightly runs.
/// </summary>
public sealed class EmergencyCopyService(
    IDbContextFactory<KeywardDbContext> dbFactory,
    ISecretBackend backend,
    DbAuditSink audit,
    IClock clock,
    ICurrentTenant tenant,
    ICurrentUser currentUser,
    IOptions<EmergencyCopyOptions> options,
    IOptions<MonitoringOptions> monitoringOptions,
    IEnumerable<IKeywardAlertPresenter> presenters,
    ILogger<EmergencyCopyService> logger) : IEmergencyCopyService
{
    private const int AlgVersion = 1;
    internal const string AuditResourceType = "EmergencyCopy";
    internal const string SettingResourceType = "EmergencyCopySetting";

    public async Task<EmergencyCopyStatus> GetStatusAsync(Guid actorUserId, Guid tenantId, CancellationToken ct = default)
    {
        EnsureScopes(actorUserId, tenantId);
        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureTenantAdminAsync(db, actorUserId, tenantId, ct).ConfigureAwait(false);

        var setting = await db.EmergencyCopySettings.AsNoTracking().FirstOrDefaultAsync(s => s.TenantId == tenantId, ct).ConfigureAwait(false);
        string? updatedBy = null;
        if (setting?.UpdatedBy is { } by)
        {
            updatedBy = await db.Users.AsNoTracking().Where(u => u.Id == by).Select(u => u.DisplayName).FirstOrDefaultAsync(ct).ConfigureAwait(false);
        }

        var runs = await db.AuditEntries.AsNoTracking()
            .Where(a => a.TenantId == tenantId && a.Action == AuditAction.Export && a.ResourceType == AuditResourceType)
            .OrderByDescending(a => a.Sequence)
            .Take(10)
            .Select(a => new { a.OccurredAt, a.ActorKind, a.Reason })
            .ToListAsync(ct).ConfigureAwait(false);

        var o = options.Value;
        return new EmergencyCopyStatus(
            o.Enabled, o.Directory, Math.Max(o.KeepCopies, 1), o.Hour, o.Environments,
            setting is not null, setting?.UpdatedAt, updatedBy,
            [.. runs.Select(r => new EmergencyCopyRun(r.OccurredAt, r.ActorKind == ActorKind.System, r.Reason ?? string.Empty))]);
    }

    public async Task<EmergencyCopyFile> CreateAsync(Guid actorUserId, Guid tenantId, string passphrase, CancellationToken ct = default)
    {
        EnsureScopes(actorUserId, tenantId);
        EmergencyCopyPolicy.EnsureStrong(passphrase);

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureTenantAdminAsync(db, actorUserId, tenantId, ct).ConfigureAwait(false);

        var now = clock.UtcNow;
        var (bytes, fileName, entries, values) = await BuildFileAsync(db, tenantId, passphrase, now, ct).ConfigureAwait(false);

        await audit.AppendAsync(
            db, new AuditRequest(tenantId, AuditAction.Export, AuditResourceType, null, actorUserId,
                $"Download: {entries} entries, {values} values"), ct).ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        var actorName = await db.Users.AsNoTracking().Where(u => u.Id == actorUserId).Select(u => u.DisplayName).FirstOrDefaultAsync(ct).ConfigureAwait(false);
        await NotifyAsync(db, tenantId, new KeywardEmergencyCopyLine(false, true, actorName, now, entries, values, fileName), ct).ConfigureAwait(false);
        return new EmergencyCopyFile(fileName, bytes, entries, values);
    }

    public async Task SetNightlyPassphraseAsync(Guid actorUserId, Guid tenantId, string? passphrase, CancellationToken ct = default)
    {
        EnsureScopes(actorUserId, tenantId);
        if (passphrase is not null)
        {
            EmergencyCopyPolicy.EnsureStrong(passphrase);
        }

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await EnsureTenantAdminAsync(db, actorUserId, tenantId, ct).ConfigureAwait(false);
        var setting = await db.EmergencyCopySettings.FirstOrDefaultAsync(s => s.TenantId == tenantId, ct).ConfigureAwait(false);
        var now = clock.UtcNow;
        if (passphrase is null)
        {
            if (setting is null)
            {
                return;
            }

            db.EmergencyCopySettings.Remove(setting);
        }
        else
        {
            var encrypted = await ProtectAsync(tenantId, passphrase, ct).ConfigureAwait(false);
            if (setting is null)
            {
                db.EmergencyCopySettings.Add(new EmergencyCopySetting(tenantId, encrypted, now, actorUserId));
            }
            else
            {
                setting.Replace(encrypted, now, actorUserId);
            }
        }

        await audit.AppendAsync(
            db, new AuditRequest(tenantId, passphrase is null ? AuditAction.Delete : AuditAction.Update, SettingResourceType, null, actorUserId,
                passphrase is null ? "Nightly passphrase removed" : "Nightly passphrase set"), ct).ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Writes today's nightly copy of the tenant in scope to <see cref="EmergencyCopyOptions.Directory"/> (temporary
    /// file, opened again, then renamed), deletes the copies beyond <see cref="EmergencyCopyOptions.KeepCopies"/> and
    /// audits it as a system action. Nothing is written without a stored passphrase. A failure is audited, mailed to
    /// the tenant admins and returned — never thrown — so one tenant cannot stop the others.
    /// </summary>
    internal async Task<EmergencyCopyNightlyResult> WriteNightlyAsync(Guid tenantId, CancellationToken ct)
    {
        if (tenant.TenantId != tenantId)
        {
            throw new UnauthorizedAccessException("The nightly copy runs in its tenant's scope.");
        }

        var directory = options.Value.Directory;
        if (string.IsNullOrWhiteSpace(directory))
        {
            return new EmergencyCopyNightlyResult(false, null, 0, 0, 0, "No directory configured (Keyward:EmergencyCopy:Directory).");
        }

        await using var db = await dbFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var setting = await db.EmergencyCopySettings.AsNoTracking().FirstOrDefaultAsync(s => s.TenantId == tenantId, ct).ConfigureAwait(false);
        if (setting is null)
        {
            return new EmergencyCopyNightlyResult(false, null, 0, 0, 0, null);
        }

        var now = clock.UtcNow;
        string? temporary = null;
        try
        {
            var passphrase = await UnprotectAsync(tenantId, setting, ct).ConfigureAwait(false);
            var (bytes, fileName, entries, values) = await BuildFileAsync(db, tenantId, passphrase, now, ct).ConfigureAwait(false);

            System.IO.Directory.CreateDirectory(directory);
            var target = Path.Combine(directory, fileName);
            temporary = target + ".tmp";
            await File.WriteAllBytesAsync(temporary, bytes, ct).ConfigureAwait(false);

            // What lies on the disk is what counts: read the written file back before it gets its real name.
            var check = KdbxReader.Read(await File.ReadAllBytesAsync(temporary, ct).ConfigureAwait(false), passphrase);
            if (check.Root.AllEntries().Count() != entries + values)
            {
                throw new InvalidDataException("The written copy does not hold every entry.");
            }

            File.Move(temporary, target, overwrite: true);
            temporary = null;
            var deleted = PruneOldCopies(directory, tenantId);

            await audit.AppendAsync(
                db, new AuditRequest(tenantId, AuditAction.Export, AuditResourceType, null, null,
                    $"Nightly: {entries} entries, {values} values → {fileName}"), ct).ConfigureAwait(false);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return new EmergencyCopyNightlyResult(true, fileName, entries, values, deleted, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "The nightly emergency copy of tenant {TenantId} failed.", tenantId);
            if (temporary is not null)
            {
                try { File.Delete(temporary); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }

            await NotifyAsync(db, tenantId, new KeywardEmergencyCopyLine(true, false, null, now, 0, 0, null, ex.Message), ct).ConfigureAwait(false);
            return new EmergencyCopyNightlyResult(false, null, 0, 0, 0, ex.Message);
        }
    }

    /// <summary>The file-name prefix of a tenant's copies: <c>keyward-{name}-{id8}-</c>, followed by the local time.</summary>
    internal static string FilePrefix(string tenantName, Guid tenantId)
    {
        var slug = new StringBuilder();
        foreach (var c in tenantName.ToLowerInvariant())
        {
            slug.Append(char.IsAsciiLetterOrDigit(c) ? c : '-');
        }

        var name = string.Join('-', slug.ToString().Split('-', StringSplitOptions.RemoveEmptyEntries));
        return $"keyward-{(name.Length == 0 ? "tenant" : name[..Math.Min(name.Length, 40)])}-{tenantId.ToString("N")[..8]}-";
    }

    /// <summary>
    /// The search pattern of a tenant's copies, by its id alone (<c>keyward-*-{id8}-</c>): the tenant's name is only
    /// decoration in the file name. Matching on the name made the nightly job miss its own copy whenever the name it
    /// read differed from the one written — it then wrote a copy every half hour and pruned the older days away.
    /// </summary>
    internal static string TenantPattern(Guid tenantId) => $"keyward-*-{tenantId.ToString("N")[..8]}-";

    /// <summary>Whether a copy of today (installation time zone) of the tenant already exists.</summary>
    internal bool HasCopyOfToday(string directory, Guid tenantId, DateTimeOffset now) =>
        System.IO.Directory.Exists(directory)
        && System.IO.Directory.EnumerateFiles(directory, $"{TenantPattern(tenantId)}{LocalTime(now):yyyy-MM-dd}-*.kdbx").Any();

    internal DateTime LocalTime(DateTimeOffset now) =>
        TimeZoneInfo.ConvertTime(now, monitoringOptions.Value.ResolveTimeZone(logger)).DateTime;

    // Newest first by the time stamp at the end of the name (yyyy-MM-dd-HHmm), so a renamed tenant's copies sort right.
    private int PruneOldCopies(string directory, Guid tenantId)
    {
        const int StampLength = 15; // yyyy-MM-dd-HHmm
        var keep = Math.Max(options.Value.KeepCopies, 1);
        var deleted = 0;
        foreach (var old in System.IO.Directory.EnumerateFiles(directory, $"{TenantPattern(tenantId)}*.kdbx")
                     .Select(f => (Path: f, Name: Path.GetFileNameWithoutExtension(f)))
                     .OrderByDescending(f => f.Name.Length >= StampLength ? f.Name[^StampLength..] : f.Name, StringComparer.Ordinal)
                     .ThenByDescending(f => f.Name, StringComparer.Ordinal)
                     .Select(f => f.Path)
                     .Skip(keep))
        {
            File.Delete(old);
            deleted++;
        }

        return deleted;
    }

    private async Task<(byte[] Bytes, string FileName, int Entries, int Values)> BuildFileAsync(
        KeywardDbContext db, Guid tenantId, string passphrase, DateTimeOffset now, CancellationToken ct)
    {
        var tenantName = await TenantNameAsync(db, tenantId, ct).ConfigureAwait(false);
        var root = new KdbxGroup($"Keyward {tenantName}");
        var entries = await AddVaultsAsync(db, tenantId, root.Child("Vaults"), ct).ConfigureAwait(false);
        var values = await AddApplicationsAsync(db, tenantId, root.Child("Applications"), ct).ConfigureAwait(false);

        var local = LocalTime(now);
        var document = new KdbxDocument(
            $"Keyward {tenantName} — emergency copy {local:yyyy-MM-dd HH:mm}",
            $"Team vaults and application values ({EnvironmentsText()}) of «{tenantName}», written {now:yyyy-MM-dd HH:mm} UTC. Personal vaults are not included.",
            root);
        var bytes = KdbxWriter.Write(document, passphrase, Math.Max(options.Value.AesKdfRounds, 1), now);

        // Never hand out or keep a copy that does not open: read it back with the same passphrase.
        var check = KdbxReader.Read(bytes, passphrase);
        if (check.Root.AllEntries().Count() != entries + values)
        {
            throw new InvalidDataException("The emergency copy does not hold every entry.");
        }

        var fileName = $"{FilePrefix(tenantName, tenantId)}{local.ToString("yyyy-MM-dd-HHmm", CultureInfo.InvariantCulture)}.kdbx";
        return (bytes, fileName, entries, values);
    }

    private string EnvironmentsText() =>
        options.Value.Environments is { Count: > 0 } environments ? string.Join(", ", environments) : "all environments";

    private static async Task<string> TenantNameAsync(KeywardDbContext db, Guid tenantId, CancellationToken ct) =>
        await db.Tenants.AsNoTracking().Where(t => t.Id == tenantId).Select(t => t.Name).FirstOrDefaultAsync(ct).ConfigureAwait(false)
        ?? "tenant";

    // Team vaults: one group per vault, the folder tree below it, each entry with its current content.
    private async Task<int> AddVaultsAsync(KeywardDbContext db, Guid tenantId, KdbxGroup vaultsGroup, CancellationToken ct)
    {
        var vaults = await db.Vaults.AsNoTracking().Where(v => v.TenantId == tenantId).ToListAsync(ct).ConfigureAwait(false);
        var vaultIds = vaults.Select(v => v.Id).ToList();
        var folders = await db.Folders.AsNoTracking().Where(f => vaultIds.Contains(f.VaultId)).ToListAsync(ct).ConfigureAwait(false);
        var folderById = folders.ToDictionary(f => f.Id);
        var items = await db.VaultItems.AsNoTracking()
            .Where(i => vaultIds.Contains(i.VaultId))
            .Join(db.VaultItemVersions.AsNoTracking(), i => i.CurrentVersionId, v => (Guid?)v.Id,
                (i, v) => new { i.Id, i.VaultId, i.FolderId, i.Type, i.Name, VersionId = v.Id, v.Encrypted, v.CreatedAt })
            .ToListAsync(ct).ConfigureAwait(false);

        var count = 0;
        foreach (var vault in vaults.OrderBy(v => v.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            var vaultGroup = vaultsGroup.Child(vault.Name);
            foreach (var item in items.Where(i => i.VaultId == vault.Id).OrderBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase))
            {
                var group = vaultGroup;
                foreach (var folderName in FolderPath(item.FolderId, folderById))
                {
                    group = group.Child(folderName);
                }

                var aad = Aad.ForVaultItemVersion(vault.TenantId, vault.OwnerType, vault.OwnerId, item.Id, item.VersionId, AlgVersion);
                var content = await DecryptAsync(item.Encrypted, aad, ct).ConfigureAwait(false);
                group.Entries.Add(ToEntry(item.Type, item.Name, content, item.CreatedAt));
                count++;
            }
        }

        return count;
    }

    private static List<string> FolderPath(Guid? folderId, IReadOnlyDictionary<Guid, Core.Domain.Human.Folder> folders)
    {
        var path = new List<string>();
        var seen = new HashSet<Guid>();
        while (folderId is { } id && folders.TryGetValue(id, out var folder) && seen.Add(id))
        {
            path.Insert(0, folder.Name);
            folderId = folder.ParentFolderId;
        }

        return path;
    }

    internal static KdbxEntry ToEntry(ItemType type, string name, string content, DateTimeOffset modified)
    {
        if (type == ItemType.Login)
        {
            var f = LoginContent.Parse(content);
            return new KdbxEntry(name, f.Username, f.Password, f.Url, f.Note, string.IsNullOrWhiteSpace(f.Totp) ? null : f.Totp, "Login", modified);
        }

        // A secure note is text to read; every other type is one secret value.
        return type == ItemType.SecureNote
            ? new KdbxEntry(name, string.Empty, string.Empty, string.Empty, content, null, type.ToString(), modified)
            : new KdbxEntry(name, string.Empty, content, string.Empty, string.Empty, null, type.ToString(), modified);
    }

    // Applications: one group per application and environment, one entry per key (title = key, password = value).
    private async Task<int> AddApplicationsAsync(KeywardDbContext db, Guid tenantId, KdbxGroup applicationsGroup, CancellationToken ct)
    {
        var projects = await db.Projects.AsNoTracking().Where(p => p.TenantId == tenantId).ToListAsync(ct).ConfigureAwait(false);
        var projectIds = projects.Select(p => p.Id).ToList();
        var wanted = options.Value.Environments ?? [];
        var environments = (await db.RuntimeEnvironments.AsNoTracking().Where(e => projectIds.Contains(e.ProjectId)).ToListAsync(ct).ConfigureAwait(false))
            .Where(e => wanted.Count == 0 || wanted.Contains(e.Name.Value, StringComparer.OrdinalIgnoreCase))
            .ToDictionary(e => e.Id);
        var secrets = await db.SoftwareSecrets.AsNoTracking()
            .Where(s => projectIds.Contains(s.ProjectId))
            .Include(s => s.Values)
            .ToListAsync(ct).ConfigureAwait(false);
        var currentIds = secrets.SelectMany(s => s.Values)
            .Where(v => v.CurrentVersionId is not null && environments.ContainsKey(v.EnvironmentId))
            .Select(v => v.CurrentVersionId!.Value)
            .ToList();
        var versions = await db.SecretVersions.AsNoTracking()
            .Where(v => currentIds.Contains(v.Id))
            .ToDictionaryAsync(v => v.Id, ct).ConfigureAwait(false);

        var count = 0;
        foreach (var project in projects.OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            foreach (var secret in secrets.Where(s => s.ProjectId == project.Id).OrderBy(s => s.Key.Value, StringComparer.OrdinalIgnoreCase))
            {
                foreach (var value in secret.Values)
                {
                    if (value.CurrentVersionId is not { } versionId
                        || !environments.TryGetValue(value.EnvironmentId, out var environment)
                        || !versions.TryGetValue(versionId, out var version))
                    {
                        continue;
                    }

                    var aad = Aad.ForSoftwareSecretVersion(tenantId, project.Id, environment.Id, secret.Id, version.Id, AlgVersion);
                    var plaintext = await DecryptAsync(version.Encrypted, aad, ct).ConfigureAwait(false);
                    var notes = value.ExpiresOn is { } due
                        ? $"Rotate by {due:yyyy-MM-dd}.{(value.Note.Length > 0 ? "\n" + value.Note : string.Empty)}"
                        : value.Note;
                    applicationsGroup.Child(project.Name).Child(environment.Name.Value).Entries.Add(
                        new KdbxEntry(secret.Key.Value, string.Empty, plaintext, string.Empty, notes, null, environment.Name.Value, version.CreatedAt));
                    count++;
                }
            }
        }

        return count;
    }

    private async Task<string> DecryptAsync(Core.Domain.ValueObjects.EncryptedValue encrypted, byte[] aad, CancellationToken ct)
    {
        var plaintext = await backend.UnprotectAsync(encrypted, aad, ct).ConfigureAwait(false);
        try
        {
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private async Task<Core.Domain.ValueObjects.EncryptedValue> ProtectAsync(Guid tenantId, string passphrase, CancellationToken ct)
    {
        var plaintext = Encoding.UTF8.GetBytes(passphrase.Trim());
        try
        {
            return await backend.ProtectAsync(plaintext, Aad.ForEmergencyCopyPassphrase(tenantId, AlgVersion), ct).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private Task<string> UnprotectAsync(Guid tenantId, EmergencyCopySetting setting, CancellationToken ct) =>
        DecryptAsync(setting.Passphrase, Aad.ForEmergencyCopyPassphrase(tenantId, AlgVersion), ct);

    // Every tenant admin hears about a download and a failed nightly copy — no opt-in, best effort.
    private async Task NotifyAsync(KeywardDbContext db, Guid tenantId, KeywardEmergencyCopyLine line, CancellationToken ct)
    {
        if (!presenters.Any())
        {
            return;
        }

        try
        {
            var recipients = await db.TenantMemberships.AsNoTracking()
                .Where(m => m.TenantId == tenantId && m.Role == TenantRole.TenantAdmin)
                .Join(db.Users.AsNoTracking().Where(u => u.DisabledAt == null), m => m.UserId, u => u.Id,
                    (m, u) => new KeywardAlertRecipient(u.Id, u.ExternalId))
                .ToListAsync(ct).ConfigureAwait(false);
            if (recipients.Count == 0)
            {
                return;
            }

            foreach (var presenter in presenters)
            {
                await presenter.NotifyEmergencyCopyAsync(tenantId, recipients, line, ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Could not tell the tenant admins of {TenantId} about an emergency copy.", tenantId);
        }
    }

    private void EnsureScopes(Guid actorUserId, Guid tenantId)
    {
        if (currentUser.UserId != actorUserId)
        {
            throw new UnauthorizedAccessException("Acting user does not match the established user scope.");
        }

        if (tenant.TenantId != tenantId)
        {
            throw new UnauthorizedAccessException("Tenant does not match the established tenant scope.");
        }
    }

    private static async Task EnsureTenantAdminAsync(KeywardDbContext db, Guid userId, Guid tenantId, CancellationToken ct)
    {
        var allowed = await db.Users.AnyAsync(u => u.Id == userId && u.IsSystemAdmin, ct).ConfigureAwait(false)
            || await db.TenantMemberships.AnyAsync(m => m.TenantId == tenantId && m.UserId == userId && m.Role == TenantRole.TenantAdmin, ct).ConfigureAwait(false);
        if (!allowed)
        {
            throw new UnauthorizedAccessException("Only a tenant admin may make or configure the emergency copy.");
        }
    }
}

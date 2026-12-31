using System.Text.Json;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Domain.Access;
using Am.Keyward.Core.Domain.Agent;
using Am.Keyward.Core.Domain.Audit;
using Am.Keyward.Core.Domain.Human;
using Am.Keyward.Core.Domain.Identity;
using Am.Keyward.Core.Domain.KeyCustody;
using Am.Keyward.Core.Domain.Software;
using Am.Keyward.Core.Domain.ValueObjects;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Am.Keyward.Infrastructure.Persistence;

/// <summary>
/// The AM KEYWARD database context. All tables live in the dedicated <see cref="Schema"/> so the
/// library can be embedded in a host's existing database without colliding; the migrations-history
/// table is scoped to the same schema (configured by callers, see the design-time factory and DI).
/// Tenant isolation is enforced by a global query filter keyed on the ambient <see cref="ICurrentTenant"/>
/// (read per query), backed in depth by SQL Server row-level security (see the SESSION_CONTEXT
/// interceptor and the TenancyIsolation migration).
/// </summary>
public sealed class KeywardDbContext(DbContextOptions<KeywardDbContext> options, ICurrentTenant tenant, ICurrentUser user)
    : DbContext(options)
{
    public const string Schema = "amkeyward";

    private readonly ICurrentTenant _tenant = tenant;
    private readonly ICurrentUser _user = user;

    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<TenantMembership> TenantMemberships => Set<TenantMembership>();
    public DbSet<UserGroup> Groups => Set<UserGroup>();
    public DbSet<GroupMembership> GroupMemberships => Set<GroupMembership>();
    public DbSet<Project> Projects => Set<Project>();
    public DbSet<RuntimeEnvironment> RuntimeEnvironments => Set<RuntimeEnvironment>();
    public DbSet<TenantDefaultEnvironment> TenantDefaultEnvironments => Set<TenantDefaultEnvironment>();
    public DbSet<SoftwareSecret> SoftwareSecrets => Set<SoftwareSecret>();
    public DbSet<SecretValue> SecretValues => Set<SecretValue>();
    public DbSet<SecretVersion> SecretVersions => Set<SecretVersion>();
    public DbSet<SoftwareClientToken> SoftwareClientTokens => Set<SoftwareClientToken>();
    public DbSet<AgentToken> AgentTokens => Set<AgentToken>();
    public DbSet<AgentTokenVaultAllowance> AgentTokenVaultAllowances => Set<AgentTokenVaultAllowance>();
    public DbSet<AgentTokenApplicationAllowance> AgentTokenApplicationAllowances => Set<AgentTokenApplicationAllowance>();
    public DbSet<RevealRequest> RevealRequests => Set<RevealRequest>();
    public DbSet<TokenDailyAccess> TokenDailyAccesses => Set<TokenDailyAccess>();
    public DbSet<TokenAccessIp> TokenAccessIps => Set<TokenAccessIp>();
    public DbSet<TokenAccessAlert> TokenAccessAlerts => Set<TokenAccessAlert>();
    public DbSet<TokenAccessMonitor> TokenAccessMonitors => Set<TokenAccessMonitor>();
    public DbSet<SecretReadAccess> SecretReadAccesses => Set<SecretReadAccess>();
    public DbSet<Vault> Vaults => Set<Vault>();
    public DbSet<Folder> Folders => Set<Folder>();
    public DbSet<VaultItem> VaultItems => Set<VaultItem>();
    public DbSet<VaultItemVersion> VaultItemVersions => Set<VaultItemVersion>();
    public DbSet<AccessGrant> AccessGrants => Set<AccessGrant>();
    public DbSet<BreakGlassGrant> BreakGlassGrants => Set<BreakGlassGrant>();
    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();
    public DbSet<AuditSubject> AuditSubjects => Set<AuditSubject>();
    public DbSet<KekCanary> KekCanaries => Set<KekCanary>();
    public DbSet<KeywardInstallation> Installations => Set<KeywardInstallation>();
    public DbSet<Core.Domain.EmergencyCopy.EmergencyCopySetting> EmergencyCopySettings => Set<Core.Domain.EmergencyCopy.EmergencyCopySetting>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.HasDefaultSchema(Schema);

        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);

        var encryptedConverter = new ValueConverter<EncryptedValue, string>(
            v => JsonSerializer.Serialize(v, json),
            s => JsonSerializer.Deserialize<EncryptedValue>(s, json)!);

        var secretKeyConverter = new ValueConverter<SecretKey, string>(
            k => k.Value,
            s => SecretKey.Create(s));

        var envNameConverter = new ValueConverter<EnvironmentName, string>(
            n => n.Value,
            s => EnvironmentName.Create(s));

        model.Entity<Tenant>(e =>
        {
            e.ToTable("Tenants");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(256).IsRequired();
            e.HasQueryFilter(x => x.Id == _tenant.TenantId);
        });

        model.Entity<AppUser>(e =>
        {
            e.ToTable("Users");
            e.HasKey(x => x.Id);
            e.Property(x => x.Issuer).HasMaxLength(512);
            e.Property(x => x.ExternalId).HasMaxLength(512).IsRequired();
            e.Property(x => x.DisplayName).HasMaxLength(256).IsRequired();
            // External users are unique per (Issuer, ExternalId). Local users have a null Issuer, which the
            // composite index does not constrain (SQL Server treats each null as distinct in a multi-column
            // unique index), so add a filtered unique index on ExternalId for local users — otherwise two
            // concurrent just-in-time creations for the same local Identity user could insert duplicate rows.
            e.HasIndex(x => new { x.Issuer, x.ExternalId }).IsUnique();
            e.HasIndex(x => x.ExternalId).IsUnique().HasFilter("[Issuer] IS NULL");
        });

        // Tenant membership: which installation-global users belong to which tenant, with a per-tenant role.
        // Installation-global (looked up at the host edge before/independent of the tenant scope, to gate a
        // caller-supplied {tenantId}), so — like the token and audit-subject tables — it has deliberately NO
        // tenant query filter and is NOT in the row-level-security policy.
        model.Entity<TenantMembership>(e =>
        {
            e.ToTable("TenantMemberships");
            e.HasKey(x => x.Id);
            e.Property(x => x.Role).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => new { x.TenantId, x.UserId }).IsUnique();
            e.HasIndex(x => x.UserId);
        });

        // Groups: tenant-scoped principals for vault sharing (share once with "IT" instead of each person).
        model.Entity<UserGroup>(e =>
        {
            e.ToTable("UserGroups");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(256).IsRequired();
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique();
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        model.Entity<GroupMembership>(e =>
        {
            e.ToTable("GroupMemberships");
            e.HasKey(x => x.Id);
            e.Property(x => x.Role).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => new { x.GroupId, x.UserId }).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.TenantId);
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        model.Entity<Project>(e =>
        {
            e.ToTable("Projects");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(256).IsRequired();
            e.Property(x => x.OwnerType).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => x.TenantId);
            // The application-service check enforces this too; the index is the race-proof backstop.
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique();
            e.HasMany(x => x.Environments).WithOne().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.Environments).UsePropertyAccessMode(PropertyAccessMode.Field);
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        model.Entity<TenantDefaultEnvironment>(e =>
        {
            e.ToTable("TenantDefaultEnvironments");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasConversion(envNameConverter).HasMaxLength(128).IsRequired();
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique();
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        model.Entity<RuntimeEnvironment>(e =>
        {
            e.ToTable("RuntimeEnvironments");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasConversion(envNameConverter).HasMaxLength(128).IsRequired();
            e.HasIndex(x => new { x.ProjectId, x.Name }).IsUnique();
            e.HasIndex(x => x.TenantId);
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        model.Entity<SoftwareSecret>(e =>
        {
            e.ToTable("SoftwareSecrets");
            e.HasKey(x => x.Id);
            e.Property(x => x.Key).HasConversion(secretKeyConverter).HasMaxLength(512).IsRequired();
            e.HasIndex(x => new { x.ProjectId, x.Key }).IsUnique(); // one key per project
            e.HasIndex(x => x.TenantId);
            e.HasMany(x => x.Values).WithOne().HasForeignKey(x => x.SoftwareSecretId).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.Values).UsePropertyAccessMode(PropertyAccessMode.Field);
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        model.Entity<SecretValue>(e =>
        {
            e.ToTable("SecretValues");
            e.HasKey(x => x.Id);
            // Every new value moves CurrentVersionId, so it is the optimistic-concurrency token (the agent API's
            // If-Match): two writers that started from the same version cannot both win.
            e.Property(x => x.CurrentVersionId).IsConcurrencyToken();
            e.Property(x => x.Note).HasMaxLength(1024).IsRequired();
            e.HasIndex(x => new { x.SoftwareSecretId, x.EnvironmentId }).IsUnique(); // one value per (secret, environment)
            e.HasIndex(x => x.TenantId);
            // The expiry-notice poller scans installation-wide for dated values; without this it would table-scan
            // SecretValues every hour. Filtered, because only a minority of values ever carries a date.
            e.HasIndex(x => x.ExpiresAt).HasFilter("[ExpiresAt] IS NOT NULL");
            e.HasMany(x => x.Versions).WithOne().HasForeignKey(x => x.SecretValueId).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.Versions).UsePropertyAccessMode(PropertyAccessMode.Field);
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        model.Entity<SecretVersion>(e =>
        {
            e.ToTable("SecretVersions");
            e.HasKey(x => x.Id);
            e.Property(x => x.Encrypted).HasConversion(encryptedConverter).IsRequired();
            e.HasIndex(x => new { x.SecretValueId, x.VersionNumber }).IsUnique();
            e.HasIndex(x => x.TenantId);
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        // The nightly emergency copy's passphrase per tenant (T2352), encrypted under the KEK like every value.
        model.Entity<Core.Domain.EmergencyCopy.EmergencyCopySetting>(e =>
        {
            e.ToTable("EmergencyCopySettings");
            e.HasKey(x => x.TenantId);
            e.Property(x => x.Passphrase).HasConversion(encryptedConverter).IsRequired();
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        model.Entity<SoftwareClientToken>(e =>
        {
            e.ToTable("SoftwareClientTokens");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(256).IsRequired();
            e.Property(x => x.Note).HasMaxLength(1024).IsRequired();
            e.Property(x => x.TokenPrefix).HasMaxLength(64).IsRequired();
            e.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.LastAccessIp).HasMaxLength(64);
            // Unique lookup handle for issued tokens; pending placeholders share the empty prefix, so the
            // uniqueness is filtered to minted values.
            e.HasIndex(x => x.TokenPrefix).IsUnique().HasFilter("[TokenPrefix] <> ''");
            e.HasIndex(x => new { x.TenantId, x.ProjectId });
            // The service-level name check enforces this too; the index is the race-proof backstop.
            e.HasIndex(x => new { x.TenantId, x.ProjectId, x.Name }).IsUnique();
            // Installation-global authentication table: deliberately NO tenant query filter and NOT in the
            // row-level-security policy — it must be looked up by prefix BEFORE the tenant is known. The
            // record carries TenantId only to scope the request once the token is authenticated. It holds
            // no secret material (only a hash + a non-secret prefix).
        });

        // Agent tokens: installation-global like the software-client tokens (looked up by prefix before the
        // tenant is known; deliberately NO tenant query filter and NOT in row-level security). Every request
        // re-checks the token, its user and the vault (AgentAuthenticator, AgentVaultAccess).
        model.Entity<AgentToken>(e =>
        {
            e.ToTable("AgentTokens");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(256).IsRequired();
            e.Property(x => x.TokenPrefix).HasMaxLength(64).IsRequired();
            e.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.AllowedNetworks).HasMaxLength(1024).IsRequired();
            e.Property(x => x.LastUsedIp).HasMaxLength(64);
            e.HasIndex(x => x.TokenPrefix).IsUnique();
            e.HasIndex(x => new { x.TenantId, x.UserId });
            e.HasMany(x => x.AllowedVaults).WithOne().HasForeignKey(x => x.TokenId).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.AllowedVaults).UsePropertyAccessMode(PropertyAccessMode.Field);
            e.HasMany(x => x.AllowedApplications).WithOne().HasForeignKey(x => x.TokenId).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.AllowedApplications).UsePropertyAccessMode(PropertyAccessMode.Field);
        });

        // The application allowlist of an agent token (ManageApplications). Deleting the application or the token
        // removes the row. Installation-global like the vault allowlist: read only through the token.
        model.Entity<AgentTokenApplicationAllowance>(e =>
        {
            e.ToTable("AgentTokenApplicationAllowances");
            e.HasKey(x => new { x.TokenId, x.ProjectId });
            e.HasIndex(x => x.ProjectId);
            e.HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId).OnDelete(DeleteBehavior.Cascade);
        });

        // The vault allowlist of an agent token. Deleting the vault or the token removes the row.
        model.Entity<AgentTokenVaultAllowance>(e =>
        {
            e.ToTable("AgentTokenVaultAllowances");
            e.HasKey(x => new { x.TokenId, x.VaultId });
            e.HasIndex(x => x.VaultId);
            e.HasOne<Vault>().WithMany().HasForeignKey(x => x.VaultId).OnDelete(DeleteBehavior.Cascade);
        });

        // Reveal requests: tenant data (query filter + row-level security). The row version serializes every
        // transition, so an approved request is consumed at most once. Deleting the item or the token removes them.
        model.Entity<RevealRequest>(e =>
        {
            e.ToTable("RevealRequests");
            e.HasKey(x => x.Id);
            e.Property(x => x.Field).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Reason).HasMaxLength(RevealRequest.MaxReasonLength).IsRequired();
            // What the person is shown: the item's name (and, after an agent rename, its earlier name) as of the request.
            e.Property(x => x.ItemNameAtRequest).HasMaxLength(VaultItem.MaxNameLength).IsRequired();
            e.Property(x => x.ItemNameBeforeAgentRename).HasMaxLength(VaultItem.MaxNameLength);
            e.Property(x => x.RowVersion).IsRowVersion();
            e.HasIndex(x => new { x.UserId, x.Status });
            e.HasIndex(x => x.TokenId);
            e.HasIndex(x => x.TenantId);
            e.HasOne<AgentToken>().WithMany().HasForeignKey(x => x.TokenId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne<VaultItem>().WithMany().HasForeignKey(x => x.ItemId).OnDelete(DeleteBehavior.Cascade);
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        // Token access statistics: pre-aggregated daily counters, seen IPs and access-pattern alerts.
        // Like the token table, these are installation-global (deliberately NO tenant query filter and NOT
        // in row-level security): they are written by the background flush outside any tenant scope, hold
        // no secret material (counts, IPs, timestamps), and every read goes through the token's
        // (tenant, project) in the statistics service. The FK to the token cascades so deleting a token
        // takes its statistics along.
        model.Entity<TokenDailyAccess>(e =>
        {
            e.ToTable("TokenDailyAccesses");
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.TokenId, x.Date }).IsUnique();
            e.HasIndex(x => x.TenantId);
            e.HasOne<SoftwareClientToken>().WithMany().HasForeignKey(x => x.TokenId).OnDelete(DeleteBehavior.Cascade);
        });

        model.Entity<TokenAccessIp>(e =>
        {
            e.ToTable("TokenAccessIps");
            e.HasKey(x => x.Id);
            e.Property(x => x.IpAddress).HasMaxLength(64).IsRequired();
            e.HasIndex(x => new { x.TokenId, x.IpAddress }).IsUnique();
            e.HasIndex(x => x.TenantId);
            e.HasOne<SoftwareClientToken>().WithMany().HasForeignKey(x => x.TokenId).OnDelete(DeleteBehavior.Cascade);
        });

        model.Entity<TokenAccessAlert>(e =>
        {
            e.ToTable("TokenAccessAlerts");
            e.HasKey(x => x.Id);
            e.Property(x => x.Kind).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.IpAddress).HasMaxLength(64);
            e.HasIndex(x => new { x.TokenId, x.CreatedAt });
            e.HasIndex(x => x.TenantId);
            // The mail job polls for not-yet-emailed alerts; the filtered index keeps that poll cheap.
            e.HasIndex(x => x.EmailedAt).HasFilter("[EmailedAt] IS NULL");
            e.HasOne<SoftwareClientToken>().WithMany().HasForeignKey(x => x.TokenId).OnDelete(DeleteBehavior.Cascade);
        });

        // Heartbeat monitoring per token (dead-man's switch). Installation-global like the other
        // statistics tables: the monitoring background service evaluates all monitors outside any tenant
        // scope, and every read goes through the token's (tenant, project) in the monitor service.
        model.Entity<TokenAccessMonitor>(e =>
        {
            e.ToTable("TokenAccessMonitors");
            e.HasKey(x => x.Id);
            e.Property(x => x.State).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => x.TokenId).IsUnique(); // at most one monitor per token
            e.HasIndex(x => x.TenantId);
            e.HasOne<SoftwareClientToken>().WithMany().HasForeignKey(x => x.TokenId).OnDelete(DeleteBehavior.Cascade);
        });

        model.Entity<SecretReadAccess>(e =>
        {
            e.ToTable("SecretReadAccesses");
            e.HasKey(x => x.Id);
            e.Property(x => x.LastReadSource).HasConversion<string>().HasMaxLength(32);
            e.HasIndex(x => new { x.SoftwareSecretId, x.EnvironmentId }).IsUnique();
            e.HasIndex(x => x.TenantId);
            e.HasOne<SoftwareSecret>().WithMany().HasForeignKey(x => x.SoftwareSecretId).OnDelete(DeleteBehavior.Cascade);
            // EnvironmentId deliberately has NO foreign key: a cascade from RuntimeEnvironment would open a
            // second cascade path (both reach the project), which SQL Server rejects — environment deletion
            // removes these rows explicitly in SoftwareSecretService.DeleteEnvironmentAsync.
        });

        // Human vaults. Isolation boundary: tenant vaults by TenantId, personal (tenant-less) vaults by
        // OwnerUserId. (Finer per-user/group sharing via AccessGrant is layered on in the application.)
        model.Entity<Vault>(e =>
        {
            e.ToTable("Vaults");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(256).IsRequired();
            e.Property(x => x.OwnerType).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.ProtectionMode).HasConversion<string>().HasMaxLength(16);
            e.HasIndex(x => x.TenantId);
            e.HasIndex(x => x.OwnerUserId);
            e.HasMany(x => x.Folders).WithOne().HasForeignKey(x => x.VaultId).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.Folders).UsePropertyAccessMode(PropertyAccessMode.Field);
            e.HasQueryFilter(x =>
                (x.TenantId != null && x.TenantId == _tenant.TenantId)
                || (x.TenantId == null && x.OwnerUserId == _user.UserId));
        });

        model.Entity<Folder>(e =>
        {
            e.ToTable("Folders");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(256).IsRequired();
            e.HasIndex(x => x.VaultId);
            e.HasIndex(x => x.TenantId);
            e.HasIndex(x => x.OwnerUserId);
            // Folder tree within a vault (null = vault root). Deliberately no FK: reparenting on delete is
            // handled explicitly in the service, and the RLS policy governs the table as a whole.
            e.HasIndex(x => x.ParentFolderId);
            e.HasQueryFilter(x =>
                (x.TenantId != null && x.TenantId == _tenant.TenantId)
                || (x.TenantId == null && x.OwnerUserId == _user.UserId));
        });

        model.Entity<VaultItem>(e =>
        {
            e.ToTable("VaultItems");
            e.HasKey(x => x.Id);
            e.Property(x => x.Type).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.Name).HasMaxLength(VaultItem.MaxNameLength).IsRequired();
            e.Property(x => x.NameBeforeAgentRename).HasMaxLength(VaultItem.MaxNameLength);
            // Every change — a new value, a rename, a folder move — renews Revision, so it is the optimistic-concurrency
            // token: two writers that both started from the same revision cannot both win (the later UPDATE finds no
            // row). It replaces CurrentVersionId in that role, which a rename did not move.
            e.Property(x => x.Revision).IsConcurrencyToken();
            // Stable, shareable deep-link id — unique so a link resolves to exactly one item, and indexed
            // because the link resolver looks items up by it. Survives cross-vault moves (see AdoptPublicId).
            e.HasIndex(x => x.PublicId).IsUnique();
            e.HasIndex(x => x.VaultId);
            e.HasIndex(x => x.FolderId);
            e.HasIndex(x => x.TenantId);
            e.HasIndex(x => x.OwnerUserId);
            // Deleting a vault MUST take its items (and, via the item cascade, their encrypted versions)
            // with it — without this FK a vault delete leaves orphaned ciphertext rows behind forever.
            e.HasOne<Vault>().WithMany().HasForeignKey(x => x.VaultId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Versions).WithOne().HasForeignKey(x => x.VaultItemId).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.Versions).UsePropertyAccessMode(PropertyAccessMode.Field);
            e.HasQueryFilter(x =>
                (x.TenantId != null && x.TenantId == _tenant.TenantId)
                || (x.TenantId == null && x.OwnerUserId == _user.UserId));
        });

        model.Entity<VaultItemVersion>(e =>
        {
            e.ToTable("VaultItemVersions");
            e.HasKey(x => x.Id);
            e.Property(x => x.Encrypted).HasConversion(encryptedConverter).IsRequired();
            e.HasIndex(x => new { x.VaultItemId, x.VersionNumber }).IsUnique();
            e.HasIndex(x => x.TenantId);
            e.HasIndex(x => x.OwnerUserId);
            e.HasQueryFilter(x =>
                (x.TenantId != null && x.TenantId == _tenant.TenantId)
                || (x.TenantId == null && x.OwnerUserId == _user.UserId));
        });

        // Access grants share a tenant-owned resource (here: a vault) with a user or group. Tenant-scoped
        // (cross-tenant grants are forbidden in v0.1). The grant is the authorization layer on top of the
        // tenant isolation boundary; access decisions go through IKeywardAccessPolicy.
        model.Entity<AccessGrant>(e =>
        {
            e.ToTable("AccessGrants");
            e.HasKey(x => x.Id);
            e.Property(x => x.PrincipalType).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Permission).HasConversion<string>().HasMaxLength(16);
            e.OwnsOne(x => x.Scope, s =>
            {
                s.Property(p => p.Kind).HasConversion<string>().HasMaxLength(16).HasColumnName("ScopeKind");
                s.Property(p => p.TargetId).HasColumnName("ScopeTargetId");
            });
            e.HasIndex(x => x.TenantId);
            e.HasIndex(x => new { x.PrincipalType, x.PrincipalId });
            // One grant per (principal, scope): UX_AccessGrants_Principal_Scope on (PrincipalType, PrincipalId,
            // ScopeKind, ScopeTargetId). It spans owner and owned (GrantScope) columns, which EF cannot express as a
            // model index, so it is created in SQL by the Review3DataIntegrity migration (EF leaves unmodelled
            // indexes alone). The services catch the unique violation of a concurrent share.
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        // Break-glass grants: dual-control emergency access. Installation-global (a cross-tenant System-Admin
        // capability gated by an explicit system-admin check), so deliberately NO tenant query filter and
        // NOT in row-level security — the grant carries the target's TenantId only to scope the recovery.
        model.Entity<BreakGlassGrant>(e =>
        {
            e.ToTable("BreakGlassGrants");
            e.HasKey(x => x.Id);
            e.Property(x => x.Reason).HasMaxLength(1024).IsRequired();
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16);
            e.OwnsOne(x => x.Scope, s =>
            {
                s.Property(p => p.Kind).HasConversion<string>().HasMaxLength(16).HasColumnName("ScopeKind");
                s.Property(p => p.TargetId).HasColumnName("ScopeTargetId");
            });
            // Optimistic concurrency: serialize the approve/reject/consume transitions so a single-use grant
            // cannot be consumed twice by two racing callers (the second SaveChanges fails).
            e.Property(x => x.RowVersion).IsRowVersion();
            e.HasIndex(x => x.Status);
            e.HasIndex(x => x.TenantId);
        });

        model.Entity<AuditEntry>(e =>
        {
            e.ToTable("AuditEntries");
            e.HasKey(x => x.Id);
            e.Property(x => x.Action).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.ResourceType).HasMaxLength(128).IsRequired();
            e.Property(x => x.PreviousHash).HasMaxLength(64).IsRequired();
            e.Property(x => x.Hash).HasMaxLength(64).IsRequired();
            // HashVersion: rows written before actor kinds existed became version 1 through the column default of
            // the AuditActorKind migration; the sink always sets the current version explicitly.
            e.Property(x => x.ActorKind).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Reason).HasMaxLength(AuditEntry.MaxReasonLength);
            e.HasIndex(x => new { x.TenantId, x.Sequence }).IsUnique();
            // One person's own trail, newest first (start page, audit view): without it the whole chain is scanned.
            e.HasIndex(x => new { x.TenantId, x.ActorPseudonymId, x.Sequence });
            e.HasQueryFilter(x => x.TenantId == _tenant.TenantId);
        });

        // Crypto-shredding directory: maps an audit pseudonym to the actor's PII, encrypted under a
        // per-subject DEK. Installation-global (a subject is stable across tenants), so — like the token
        // table — it has deliberately NO tenant query filter and is NOT in the row-level-security policy:
        // it is looked up by pseudonym/subject reference independent of the active tenant, and holds only
        // ciphertext (cleared on erasure), never plaintext PII.
        model.Entity<AuditSubject>(e =>
        {
            e.ToTable("AuditSubjects");
            e.HasKey(x => x.Id);
            e.Property(x => x.SubjectReference).HasMaxLength(256).IsRequired();
            // Nullable converter (NULL once erased) — a dedicated converter keeps the column nullable.
            e.Property(x => x.EncryptedPii).HasConversion(
                v => v == null ? null : JsonSerializer.Serialize(v, json),
                s => s == null ? null : JsonSerializer.Deserialize<EncryptedValue>(s, json));
            // One live (not erased) pseudonym per actor: concurrent first audits of a new actor cannot create two.
            // After an erasure the actor gets a fresh pseudonym, so erased rows are outside the constraint.
            e.HasIndex(x => x.SubjectReference).IsUnique().HasFilter("[ErasedAt] IS NULL");
        });

        // Key-ownership canary: ONE row for the whole database, so — like the token and audit-subject
        // tables — it has deliberately no tenant query filter and is NOT in the row-level-security policy.
        // It must be readable by every installation regardless of the active tenant, which is the point:
        // it is what an installation checks BEFORE it knows whether it may touch this data at all. It holds
        // a publicly known plaintext's ciphertext, so exempting it discloses nothing.
        model.Entity<KekCanary>(e =>
        {
            e.ToTable("KekCanary");
            e.HasKey(x => x.Id);
            // Never generated: the fixed singleton key is what makes a concurrent second insert collide
            // instead of silently creating a second canary.
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.KekId).HasMaxLength(128).IsRequired();
            e.Property(x => x.Wrapped).IsRequired();
            e.Property(x => x.CreatedBy).HasMaxLength(256).IsRequired();
        });

        // Who else runs against this database. Installation-global for the same reason as the canary: an
        // installation compares itself against the others BEFORE any tenant is in scope. Diagnostic only.
        model.Entity<KeywardInstallation>(e =>
        {
            e.ToTable("Installations");
            e.HasKey(x => x.Id);
            e.Property(x => x.InstallationKey).HasMaxLength(512).IsRequired();
            e.Property(x => x.MachineName).HasMaxLength(128).IsRequired();
            e.Property(x => x.EnvironmentName).HasMaxLength(64).IsRequired();
            e.Property(x => x.ApplicationName).HasMaxLength(256).IsRequired();
            e.Property(x => x.KekId).HasMaxLength(128).IsRequired();
            e.Property(x => x.KeyCustodyLocation).HasMaxLength(512);
            e.Property(x => x.SchemaVersion).HasMaxLength(256);
            // Unique so a redeploy of the same installation updates its row instead of adding one — and so
            // two simultaneous starts of it collide rather than both inserting.
            e.HasIndex(x => x.InstallationKey).IsUnique();
        });
    }
}

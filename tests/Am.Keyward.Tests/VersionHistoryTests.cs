using System.Security.Cryptography;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.Identity;
using Am.Keyward.Infrastructure;
using Am.Keyward.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Am.Keyward.Tests;

/// <summary>
/// The version history (T2351 A+): changed fields without values, viewing an old version (audited), restoring it as
/// a new version, the same for application values, and the cleanup rule (10 versions or replaced a year ago,
/// whichever first; the current version never).
/// </summary>
[TestClass]
public class VersionHistoryTests
{
    private static readonly string ConnectionString = TestConfig.ConnectionString;

    private sealed record World(ServiceProvider Provider, Guid TenantId, Guid Admin, Guid Manager, Guid Reader, Guid VaultId, Guid ItemId);

    private static async Task<World?> SeedAsync()
    {
        var services = new ServiceCollection();
        services.AddKeyward(ConnectionString, RandomNumberGenerator.GetBytes(32), "test-kek:v1");
        var provider = services.BuildServiceProvider();

        using (var probe = provider.CreateScope())
        {
            if (!await probe.ServiceProvider.GetRequiredService<KeywardDbContext>().Database.CanConnectAsync())
            {
                await provider.DisposeAsync();
                return null;
            }
        }

        var tenantId = Guid.NewGuid();
        var admin = Guid.NewGuid();
        var manager = Guid.NewGuid();
        var reader = Guid.NewGuid();
        using (var seed = ScopeFor(provider, tenantId, admin))
        {
            var db = seed.ServiceProvider.GetRequiredService<KeywardDbContext>();
            db.Tenants.Add(new Tenant(tenantId, "version-history", isSystemTenant: false, DateTimeOffset.UtcNow));
            foreach (var (id, name, role) in new[] { (admin, "Ada Admin", TenantRole.TenantAdmin), (manager, "Max Manager", TenantRole.Member), (reader, "Rita Reader", TenantRole.Member) })
            {
                db.Users.Add(new AppUser(id, issuer: null, externalId: $"user-{id:N}", displayName: name, isSystemAdmin: false, DateTimeOffset.UtcNow));
                db.TenantMemberships.Add(new TenantMembership(Guid.NewGuid(), tenantId, id, role, DateTimeOffset.UtcNow));
            }

            await db.SaveChangesAsync();
        }

        Guid vaultId, itemId;
        using (var scope = ScopeFor(provider, tenantId, manager))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            vaultId = await vaults.CreateTenantVaultAsync(new CreateTenantVaultCommand(manager, tenantId, "IT"));
            itemId = await vaults.AddItemAsync(new AddVaultItemCommand(manager, vaultId, null, ItemType.Login, "Firewall",
                LoginContent.ToJson("https://fw", "root", "pw-1", "")));
            await vaults.ShareWithUserAsync(new ShareVaultWithUserCommand(manager, tenantId, vaultId, reader, Permission.Read));

            // v2: new password · v3: only the note · v4: renamed, same content
            await vaults.UpdateItemAsync(new UpdateVaultItemCommand(manager, itemId, "Firewall", null, LoginContent.ToJson("https://fw", "root", "pw-2", "")));
            await vaults.UpdateItemAsync(new UpdateVaultItemCommand(manager, itemId, "Firewall", null, LoginContent.ToJson("https://fw", "root", "pw-2", "rotated")));
            await vaults.UpdateItemAsync(new UpdateVaultItemCommand(manager, itemId, "Firewall HQ", null, LoginContent.ToJson("https://fw", "root", "pw-2", "rotated")));
        }

        return new World(provider, tenantId, admin, manager, reader, vaultId, itemId);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task History_names_changed_fields_and_who_without_values()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        using var scope = ScopeFor(w.Provider, w.TenantId, w.Reader);
        var history = await scope.ServiceProvider.GetRequiredService<IVaultService>().GetItemHistoryAsync(w.Reader, w.ItemId);

        CollectionAssert.AreEqual(new[] { 4, 3, 2, 1 }, history.Select(h => h.VersionNumber).ToList(), "newest first");
        Assert.IsTrue(history[0].IsCurrent);
        Assert.IsTrue(history.Skip(1).All(h => !h.IsCurrent));
        CollectionAssert.AreEqual(Array.Empty<string>(), history[0].ChangedFields!.ToList(), "a rename stores a version with the same content");
        CollectionAssert.AreEqual(new[] { VersionField.Note }, history[1].ChangedFields!.ToList());
        CollectionAssert.AreEqual(new[] { VersionField.Password }, history[2].ChangedFields!.ToList());
        Assert.IsNull(history[3].ChangedFields, "the first version has nothing before it");
        Assert.IsTrue(history.All(h => h.CreatedByName == "Max Manager"));
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Viewing_an_old_version_is_audited_and_restoring_needs_write()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Reader))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            var v1 = await vaults.GetItemVersionAsync(w.Reader, w.ItemId, 1);
            Assert.AreEqual("pw-1", LoginContent.Parse(v1.Content).Password);
            Assert.AreEqual(1, v1.VersionNumber);

            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => vaults.RestoreItemVersionAsync(w.Reader, w.ItemId, 1, null));
            await Assert.ThrowsExactlyAsync<VersionNotFoundException>(() => vaults.GetItemVersionAsync(w.Reader, w.ItemId, 99));

            var audit = await scope.ServiceProvider.GetRequiredService<KeywardDbContext>().AuditEntries.AsNoTracking()
                .Where(a => a.TenantId == w.TenantId && a.ResourceType == "VaultItemVersion" && a.ResourceId == w.ItemId)
                .ToListAsync();
            Assert.AreEqual("v1", audit.Single().Reason);
            Assert.AreEqual(AuditAction.Read, audit.Single().Action);
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Manager))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            await Assert.ThrowsExactlyAsync<VaultItemVersionConflictException>(() => vaults.RestoreItemVersionAsync(w.Manager, w.ItemId, 1, Guid.NewGuid()));

            var before = await vaults.GetItemAsync(w.Manager, w.ItemId);
            await vaults.RestoreItemVersionAsync(w.Manager, w.ItemId, 1, before!.VersionId);

            var after = await vaults.GetItemAsync(w.Manager, w.ItemId);
            Assert.AreEqual("pw-1", LoginContent.Parse(after!.Content).Password, "the old content is current again");
            Assert.AreEqual("Firewall HQ", after.Name, "the name is not part of a version");

            var history = await vaults.GetItemHistoryAsync(w.Manager, w.ItemId);
            Assert.AreEqual(5, history[0].VersionNumber, "restored as a NEW version; the history stays complete");
            Assert.HasCount(5, history);
            CollectionAssert.AreEquivalent(new[] { VersionField.Password, VersionField.Note }, history[0].ChangedFields!.ToList());

            var restored = await scope.ServiceProvider.GetRequiredService<KeywardDbContext>().AuditEntries.AsNoTracking()
                .Where(a => a.TenantId == w.TenantId && a.ResourceType == "VaultItem" && a.ResourceId == w.ItemId && a.Action == AuditAction.Update)
                .OrderByDescending(a => a.Sequence)
                .FirstAsync();
            Assert.AreEqual("Restored v1", restored.Reason);
        }
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Application_values_have_the_same_history_view_and_restore()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        using var scope = ScopeFor(w.Provider, w.TenantId, w.Admin);
        var application = await scope.ServiceProvider.GetRequiredService<IProjectService>().CreateAsync(w.TenantId, "Billing", w.Admin);
        var secrets = scope.ServiceProvider.GetRequiredService<ISoftwareSecretService>();
        await secrets.StoreAsync(new StoreSoftwareSecretCommand(w.TenantId, application, "Production", "Api:Key", "key-1", w.Admin));
        await secrets.StoreAsync(new StoreSoftwareSecretCommand(w.TenantId, application, "Production", "Api:Key", "key-2", w.Admin));

        var history = await secrets.GetValueHistoryAsync(w.TenantId, application, "Api:Key", "Production");
        CollectionAssert.AreEqual(new[] { 2, 1 }, history.Select(h => h.VersionNumber).ToList());
        CollectionAssert.AreEqual(new[] { VersionField.Value }, history[0].ChangedFields!.ToList());
        Assert.AreEqual("Ada Admin", history[0].CreatedByName);
        Assert.IsEmpty(await secrets.GetValueHistoryAsync(w.TenantId, application, "Api:Key", "Development"), "no value there yet");

        var v1 = await secrets.GetValueVersionAsync(w.TenantId, application, "Api:Key", "Production", 1, w.Admin);
        Assert.AreEqual("key-1", v1.Value);

        var stored = await secrets.RestoreValueVersionAsync(w.TenantId, application, "Api:Key", "Production", 1, w.Admin);
        Assert.AreEqual(3, stored.VersionNumber);
        var detail = await secrets.GetSecretAsync(w.TenantId, application, "Api:Key");
        Assert.AreEqual("key-1", detail!.Environments.Single(e => e.Environment == "Production").Value);

        var audit = await scope.ServiceProvider.GetRequiredService<KeywardDbContext>().AuditEntries.AsNoTracking()
            .Where(a => a.TenantId == w.TenantId && a.ResourceId == stored.SecretId)
            .OrderBy(a => a.Sequence)
            .ToListAsync();
        Assert.IsTrue(audit.Any(a => a.Action == AuditAction.Read && a.ResourceType == "SoftwareSecretVersion" && a.Reason == "Production v1"));
        Assert.IsTrue(audit.Any(a => a.Action == AuditAction.Update && a.Reason == "Production: Restored v1"));
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Cleanup_keeps_ten_versions_drops_those_replaced_a_year_ago_and_never_the_current()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        Guid busy, old, personalItem, application;
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Manager))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            busy = await vaults.AddItemAsync(new AddVaultItemCommand(w.Manager, w.VaultId, null, ItemType.SecureNote, "busy", "v1"));
            for (var n = 2; n <= 13; n++)
            {
                await vaults.UpdateItemAsync(new UpdateVaultItemCommand(w.Manager, busy, "busy", null, $"v{n}"));
            }

            old = await vaults.AddItemAsync(new AddVaultItemCommand(w.Manager, w.VaultId, null, ItemType.SecureNote, "old", "only"));

            var personal = await vaults.CreatePersonalVaultAsync(new CreatePersonalVaultCommand(w.Manager, "Mine"));
            personalItem = await vaults.AddItemAsync(new AddVaultItemCommand(w.Manager, personal, null, ItemType.SecureNote, "mine", "p1"));
            for (var n = 2; n <= 12; n++)
            {
                await vaults.UpdateItemAsync(new UpdateVaultItemCommand(w.Manager, personalItem, "mine", null, $"p{n}"));
            }
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
        {
            application = await scope.ServiceProvider.GetRequiredService<IProjectService>().CreateAsync(w.TenantId, "Busy app", w.Admin);
            var secrets = scope.ServiceProvider.GetRequiredService<ISoftwareSecretService>();
            for (var n = 1; n <= 12; n++)
            {
                await secrets.StoreAsync(new StoreSoftwareSecretCommand(w.TenantId, application, "Production", "Api:Key", $"k{n}", w.Admin));
            }

            // Ages: v4 of «busy» was replaced (by v5) 400 days ago; «old» has only its current version, two years old.
            var db = scope.ServiceProvider.GetRequiredService<KeywardDbContext>();
            var longAgo = DateTimeOffset.UtcNow.AddDays(-500);
            var replacedLongAgo = DateTimeOffset.UtcNow.AddDays(-400);
            await db.VaultItemVersions.Where(v => v.VaultItemId == busy && v.VersionNumber <= 4).ExecuteUpdateAsync(s => s.SetProperty(v => v.CreatedAt, longAgo));
            await db.VaultItemVersions.Where(v => v.VaultItemId == busy && v.VersionNumber == 5).ExecuteUpdateAsync(s => s.SetProperty(v => v.CreatedAt, replacedLongAgo));
            await db.VaultItemVersions.Where(v => v.VaultItemId == old).ExecuteUpdateAsync(s => s.SetProperty(v => v.CreatedAt, DateTimeOffset.UtcNow.AddDays(-730)));
        }

        var job = new KeywardRetentionBackgroundService(
            w.Provider.GetRequiredService<IServiceScopeFactory>(), w.Provider.GetRequiredService<IClock>(),
            Options.Create(new KeywardRetentionOptions()), NullLogger<KeywardRetentionBackgroundService>.Instance);
        var removed = await job.PruneVersionHistoryAsync(DateTimeOffset.UtcNow, CancellationToken.None);
        Assert.IsGreaterThanOrEqualTo(3 + 1 + 2 + 2, removed);

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Manager))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            CollectionAssert.AreEqual(
                Enumerable.Range(5, 9).Reverse().ToList(),
                (await vaults.GetItemHistoryAsync(w.Manager, busy)).Select(h => h.VersionNumber).ToList(),
                "v1–v3 beyond ten, v4 replaced more than a year ago; v5 was replaced by v6 only now");
            Assert.HasCount(1, await vaults.GetItemHistoryAsync(w.Manager, old), "the current version is never removed");
            Assert.AreEqual(10, (await vaults.GetItemHistoryAsync(w.Manager, personalItem)).Count, "personal vaults follow the same rule");

            var oldest = (await vaults.GetItemHistoryAsync(w.Manager, busy)).Last();
            Assert.IsNull(oldest.ChangedFields, "the version before the oldest kept one is gone");
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
        {
            var values = await scope.ServiceProvider.GetRequiredService<ISoftwareSecretService>()
                .GetValueHistoryAsync(w.TenantId, application, "Api:Key", "Production");
            Assert.HasCount(10, values);
            Assert.AreEqual(12, values[0].VersionNumber);

            var pruned = await scope.ServiceProvider.GetRequiredService<KeywardDbContext>().AuditEntries.AsNoTracking()
                .Where(a => a.TenantId == w.TenantId && a.ResourceType == "VersionHistory")
                .ToListAsync();
            Assert.AreEqual(AuditAction.Delete, pruned.Single().Action);
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Manager))
        {
            // A new version still gets the next number: the counter does not depend on what is kept.
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            await vaults.UpdateItemAsync(new UpdateVaultItemCommand(w.Manager, busy, "busy", null, "v14"));
            Assert.AreEqual(14, (await vaults.GetItemHistoryAsync(w.Manager, busy))[0].VersionNumber);
        }
    }

    [TestMethod]
    public void Diff_compares_login_fields_and_other_types_as_one_value()
    {
        var a = LoginContent.ToJson("https://a", "u", "p", "n");
        Assert.IsEmpty(VersionDiff.ChangedFields(ItemType.Login, a, a));
        CollectionAssert.AreEqual(
            new[] { VersionField.Url, VersionField.Username },
            VersionDiff.ChangedFields(ItemType.Login, a, LoginContent.ToJson("https://b", "v", "p", "n")).ToList());
        CollectionAssert.AreEqual(new[] { VersionField.Value }, VersionDiff.ChangedFields(ItemType.SecureNote, "x", "y").ToList());
        Assert.IsEmpty(VersionDiff.ChangedFields(ItemType.SecureNote, "x", "x"));
    }

    private static IServiceScope ScopeFor(ServiceProvider provider, Guid tenantId, Guid userId)
    {
        var scope = provider.CreateScope();
        scope.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(tenantId);
        scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(userId);
        return scope;
    }
}

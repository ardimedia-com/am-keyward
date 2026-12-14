using System.Security.Cryptography;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.Identity;
using Am.Keyward.Infrastructure;
using Am.Keyward.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Am.Keyward.Tests;

/// <summary>
/// The audit view (T2350 A+): who opened an entry, what a person opened, rights by role, the personal chain kept to
/// its owner, show/copy recorded one by one, chain verification and the CSV export (itself audited).
/// </summary>
[TestClass]
public class AuditViewTests
{
    private static readonly string ConnectionString = TestConfig.ConnectionString;

    private sealed record World(ServiceProvider Provider, Guid TenantId, Guid Admin, Guid Manager, Guid Reader, Guid VaultId, Guid ItemId);

    private static async Task<World?> SeedAsync()
    {
        var services = new ServiceCollection();
        services.AddKeyward(ConnectionString, RandomNumberGenerator.GetBytes(32), "test-kek:v1");
        var provider = services.BuildServiceProvider();

        var tenantId = Guid.NewGuid();
        var admin = Guid.NewGuid();
        var manager = Guid.NewGuid();
        var reader = Guid.NewGuid();
        using (var probe = provider.CreateScope())
        {
            if (!await probe.ServiceProvider.GetRequiredService<KeywardDbContext>().Database.CanConnectAsync())
            {
                await provider.DisposeAsync();
                return null;
            }
        }

        using (var seed = ScopeFor(provider, tenantId, admin))
        {
            var db = seed.ServiceProvider.GetRequiredService<KeywardDbContext>();
            db.Tenants.Add(new Tenant(tenantId, "audit-view", isSystemTenant: false, DateTimeOffset.UtcNow));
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
        }

        // The reader opens the entry, shows the password and copies it.
        using (var scope = ScopeFor(provider, tenantId, reader))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            Assert.IsNotNull(await vaults.GetItemAsync(reader, itemId));
            await vaults.RecordFieldAccessAsync(reader, itemId, AuditAction.Show, AuditedField.Password);
            await vaults.RecordFieldAccessAsync(reader, itemId, AuditAction.Copy, AuditedField.Password);
        }

        return new World(provider, tenantId, admin, manager, reader, vaultId, itemId);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Who_opened_this_entry_lists_open_show_and_copy_with_names()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        using var scope = ScopeFor(w.Provider, w.TenantId, w.Manager);
        var view = scope.ServiceProvider.GetRequiredService<IAuditViewService>();

        var page = await view.QueryAsync(w.Manager, w.TenantId, new AuditQuery(AuditViewScope.Item, w.ItemId));
        var byReader = page.Entries.Where(e => e.ActorName == "Rita Reader").ToList();
        CollectionAssert.AreEquivalent(new[] { AuditAction.Read, AuditAction.Show, AuditAction.Copy }, byReader.Select(e => e.Action).ToList());
        Assert.IsTrue(byReader.All(e => e.ResourceName == "Firewall" && e.ContainerName == "IT"));
        Assert.AreEqual(AuditedField.Password, byReader.Single(e => e.Action == AuditAction.Copy).Reason);
        Assert.IsTrue(page.Entries.Any(e => e.Action == AuditAction.Create && e.ActorName == "Max Manager"), "the creation is part of the entry's trail");

        // Newest first.
        CollectionAssert.AreEqual(page.Entries.OrderByDescending(e => e.Sequence).Select(e => e.Sequence).ToList(), page.Entries.Select(e => e.Sequence).ToList());
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Rights_follow_the_role()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;

        // A reader (Read grant only) sees their own actions, but neither the entry's trail nor the tenant's or a person's.
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Reader))
        {
            var view = scope.ServiceProvider.GetRequiredService<IAuditViewService>();
            var access = await view.GetAccessAsync(w.Reader, w.TenantId);
            Assert.IsFalse(access.IsTenantAdmin);
            Assert.IsFalse(access.CanViewVault(w.VaultId));

            var own = await view.QueryAsync(w.Reader, w.TenantId, new AuditQuery(AuditViewScope.Own));
            Assert.IsTrue(own.Entries.Count >= 3);
            Assert.IsTrue(own.Entries.All(e => e.ActorName == "Rita Reader"));

            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => view.QueryAsync(w.Reader, w.TenantId, new AuditQuery(AuditViewScope.Item, w.ItemId)));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => view.QueryAsync(w.Reader, w.TenantId, new AuditQuery(AuditViewScope.Tenant)));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => view.QueryAsync(w.Reader, w.TenantId, new AuditQuery(AuditViewScope.Person, w.Manager)));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => view.VerifyChainAsync(w.Reader, w.TenantId, personalChain: false));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => view.ListPeopleAsync(w.Reader, w.TenantId));
        }

        // The manager (Manage grant) reads the vault, but not the tenant.
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Manager))
        {
            var view = scope.ServiceProvider.GetRequiredService<IAuditViewService>();
            Assert.IsTrue((await view.GetAccessAsync(w.Manager, w.TenantId)).CanViewVault(w.VaultId));
            var vault = await view.QueryAsync(w.Manager, w.TenantId, new AuditQuery(AuditViewScope.Vault, w.VaultId));
            Assert.IsTrue(vault.Entries.Any(e => e.Action == AuditAction.Grant && e.ResourceName == "IT"), "the share is part of the vault's trail");
            Assert.IsTrue(vault.Entries.Any(e => e.Action == AuditAction.Copy));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => view.QueryAsync(w.Manager, w.TenantId, new AuditQuery(AuditViewScope.Tenant)));
        }

        // The tenant admin reads everything: «what did Rita open», the whole tenant, people, and verifies the chain.
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
        {
            var view = scope.ServiceProvider.GetRequiredService<IAuditViewService>();
            var access = await view.GetAccessAsync(w.Admin, w.TenantId);
            Assert.IsTrue(access.IsTenantAdmin);
            Assert.IsTrue(access.CanViewVault(w.VaultId), "a tenant admin may read every team vault's trail");

            var rita = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Person, w.Reader));
            Assert.IsTrue(rita.Entries.Count >= 3 && rita.Entries.All(e => e.ActorName == "Rita Reader"));

            var copies = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant, Action: AuditAction.Copy));
            Assert.AreEqual(1, copies.Entries.Count);

            var people = await view.ListPeopleAsync(w.Admin, w.TenantId);
            Assert.AreEqual(3, people.Count);

            var status = await view.VerifyChainAsync(w.Admin, w.TenantId, personalChain: false);
            Assert.IsTrue(status.IsIntact, status.Detail);
            Assert.IsTrue(status.EntriesChecked >= 6);

            // Not a system admin: the installation-wide personal chain is not theirs to verify.
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => view.VerifyChainAsync(w.Admin, w.TenantId, personalChain: true));
        }
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Paging_filters_and_csv_export()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        using var scope = ScopeFor(w.Provider, w.TenantId, w.Admin);
        var view = scope.ServiceProvider.GetRequiredService<IAuditViewService>();

        var all = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant));
        var first = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant, Take: 2));
        Assert.AreEqual(2, first.Entries.Count);
        Assert.IsNotNull(first.NextBefore);
        var second = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant, Before: first.NextBefore, Take: 500));
        CollectionAssert.AreEqual(all.Entries.Select(e => e.Sequence).ToList(), first.Entries.Concat(second.Entries).Select(e => e.Sequence).ToList());
        Assert.IsNull(second.NextBefore);

        var future = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant, From: DateTimeOffset.UtcNow.AddDays(1)));
        Assert.IsEmpty(future.Entries);
        var vaultsOnly = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant, Category: AuditResourceCategory.Applications));
        Assert.IsEmpty(vaultsOnly.Entries);
        var people = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant, ActorKind: ActorKind.User));
        Assert.AreEqual(all.Entries.Count, people.Entries.Count);

        var csv = await view.ExportCsvAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant));
        var lines = csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.StartsWith("OccurredAtUtc,", lines[0]);
        Assert.AreEqual(all.Entries.Count + 1, lines.Length);
        Assert.IsTrue(lines.Any(l => l.Contains("Rita Reader", StringComparison.Ordinal) && l.Contains(",Copy,", StringComparison.Ordinal)));

        // The export itself is on the chain.
        var exports = await view.QueryAsync(w.Admin, w.TenantId, new AuditQuery(AuditViewScope.Tenant, Action: AuditAction.Export));
        Assert.AreEqual("AuditExport", exports.Entries.Single().ResourceType);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Personal_chain_shows_only_the_callers_own_entries()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        Guid readerItem;
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Reader))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            var personal = await vaults.CreatePersonalVaultAsync(new CreatePersonalVaultCommand(w.Reader, "Rita privat"));
            readerItem = await vaults.AddItemAsync(new AddVaultItemCommand(w.Reader, personal, null, ItemType.Generic, "PIN", "1234"));
            await vaults.RecordFieldAccessAsync(w.Reader, readerItem, AuditAction.Show, AuditedField.Value);
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Manager))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            var personal = await vaults.CreatePersonalVaultAsync(new CreatePersonalVaultCommand(w.Manager, "Max privat"));
            await vaults.AddItemAsync(new AddVaultItemCommand(w.Manager, personal, null, ItemType.Generic, "Garage", "9999"));

            var view = scope.ServiceProvider.GetRequiredService<IAuditViewService>();
            var mine = await view.QueryAsync(w.Manager, w.TenantId, new AuditQuery(AuditViewScope.Personal));
            Assert.IsTrue(mine.Entries.Count >= 2);
            Assert.IsTrue(mine.Entries.All(e => e.PersonalChain && e.ActorName == "Max Manager"), "never another user's personal entries");

            // Another user's personal entry cannot be read through the entry scope either.
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => view.QueryAsync(w.Manager, w.TenantId, new AuditQuery(AuditViewScope.Item, readerItem)));
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Reader))
        {
            var view = scope.ServiceProvider.GetRequiredService<IAuditViewService>();
            var item = await view.QueryAsync(w.Reader, w.TenantId, new AuditQuery(AuditViewScope.Item, readerItem));
            Assert.IsTrue(item.Entries.Any(e => e.Action == AuditAction.Show && e.ResourceName == "PIN" && e.ContainerName == "Rita privat"));
            Assert.IsTrue((await view.GetAccessAsync(w.Reader, w.TenantId)).Vaults.Any(v => v.IsPersonal && v.Name == "Rita privat"));
        }
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Field_access_needs_read_and_a_known_field()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        var outsider = Guid.NewGuid();
        using (var scope = ScopeFor(w.Provider, w.TenantId, outsider))
        {
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() =>
                scope.ServiceProvider.GetRequiredService<IVaultService>().RecordFieldAccessAsync(outsider, w.ItemId, AuditAction.Copy, AuditedField.Password));
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Reader))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            await Assert.ThrowsExactlyAsync<ArgumentException>(() => vaults.RecordFieldAccessAsync(w.Reader, w.ItemId, AuditAction.Delete, AuditedField.Password));
            await Assert.ThrowsExactlyAsync<ArgumentException>(() => vaults.RecordFieldAccessAsync(w.Reader, w.ItemId, AuditAction.Copy, "<script>"));
        }
    }

    [TestMethod]
    public void Csv_cells_are_quoted_and_formula_safe()
    {
        Assert.AreEqual("plain", AuditViewService.Cell("plain"));
        Assert.AreEqual("\"a,b\"", AuditViewService.Cell("a,b"));
        Assert.AreEqual("\"say \"\"hi\"\"\"", AuditViewService.Cell("say \"hi\""));
        Assert.AreEqual("'=1+1", AuditViewService.Cell("=1+1"));
        Assert.AreEqual("'@SUM(A1)", AuditViewService.Cell("@SUM(A1)"));
    }

    private static IServiceScope ScopeFor(ServiceProvider provider, Guid tenantId, Guid userId)
    {
        var scope = provider.CreateScope();
        scope.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(tenantId);
        scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(userId);
        return scope;
    }
}

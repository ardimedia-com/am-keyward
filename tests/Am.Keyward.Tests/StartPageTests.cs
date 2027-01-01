using System.Security.Cryptography;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.Agent;
using Am.Keyward.Core.Domain.Identity;
using Am.Keyward.Infrastructure;
using Am.Keyward.Infrastructure.Persistence;
using Am.Keyward.Ui.Blazor;
using Microsoft.Extensions.DependencyInjection;

namespace Am.Keyward.Tests;

/// <summary>
/// The start page (T3519 A): what a person used last — team and personal entries, only while still within reach —, what
/// runs out soon and for whom, and which sections the menu offers.
/// </summary>
[TestClass]
public class StartPageTests
{
    private static readonly string ConnectionString = TestConfig.ConnectionString;

    private sealed record World(ServiceProvider Provider, Guid TenantId, Guid Admin, Guid Member, Guid TeamVaultId, Guid TeamItemId, Guid PersonalItemId);

    /// <summary>An admin with a team vault shared with a member, who also has a personal vault with one entry.</summary>
    private static async Task<World> SeedAsync()
    {
        var services = new ServiceCollection();
        services.AddKeyward(ConnectionString, RandomNumberGenerator.GetBytes(32), "test-kek:v1");
        var provider = services.BuildServiceProvider();
        var tenantId = Guid.NewGuid();
        var admin = Guid.NewGuid();
        var member = Guid.NewGuid();

        using (var probe = provider.CreateScope())
        {
            if (!await probe.ServiceProvider.GetRequiredService<KeywardDbContext>().Database.CanConnectAsync())
            {
                await provider.DisposeAsync();
                Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            }
        }

        using (var seed = ScopeFor(provider, tenantId, admin))
        {
            var db = seed.ServiceProvider.GetRequiredService<KeywardDbContext>();
            db.Tenants.Add(new Tenant(tenantId, "start-page", isSystemTenant: false, DateTimeOffset.UtcNow));
            foreach (var (id, name, role) in new[] { (admin, "Ada Admin", TenantRole.TenantAdmin), (member, "Mia Member", TenantRole.Member) })
            {
                db.Users.Add(new AppUser(id, issuer: null, externalId: $"user-{id:N}", displayName: name, isSystemAdmin: false, DateTimeOffset.UtcNow));
                db.TenantMemberships.Add(new TenantMembership(Guid.NewGuid(), tenantId, id, role, DateTimeOffset.UtcNow));
            }

            await db.SaveChangesAsync();
        }

        Guid teamVault, teamItem, personalItem;
        using (var scope = ScopeFor(provider, tenantId, admin))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            teamVault = await vaults.CreateTenantVaultAsync(new CreateTenantVaultCommand(admin, tenantId, "IT"));
            teamItem = await vaults.AddItemAsync(new AddVaultItemCommand(admin, teamVault, null, ItemType.Login, "Firewall", LoginContent.ToJson("https://fw", "root", "pw", "")));
            await vaults.AddItemAsync(new AddVaultItemCommand(admin, teamVault, null, ItemType.SecureNote, "Never opened by the member", "x"));
            await vaults.ShareWithUserAsync(new ShareVaultWithUserCommand(admin, tenantId, teamVault, member, Permission.Read));
        }

        using (var scope = ScopeFor(provider, tenantId, member))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            var personalVault = await vaults.CreatePersonalVaultAsync(new CreatePersonalVaultCommand(member, "Private"));
            personalItem = await vaults.AddItemAsync(new AddVaultItemCommand(member, personalVault, null, ItemType.SecureNote, "Library", "12345"));
            Assert.IsNotNull(await vaults.GetItemAsync(member, teamItem));
            await vaults.RecordFieldAccessAsync(member, teamItem, AuditAction.Show, AuditedField.Password);
            await vaults.RecordFieldAccessAsync(member, teamItem, AuditAction.Copy, AuditedField.Password);
        }

        return new World(provider, tenantId, admin, member, teamVault, teamItem, personalItem);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Last_used_lists_team_and_personal_entries_once_newest_first()
    {
        var w = await SeedAsync();
        await using var _ = w.Provider;

        var start = await StartAsync(w, w.Member);

        CollectionAssert.AreEqual(new[] { "Firewall", "Library" }, start.Recent.Select(r => r.Name).ToList());
        CollectionAssert.AreEqual(new[] { "IT", "Private" }, start.Recent.Select(r => r.Container).ToList());
        Assert.IsTrue(start.Recent.All(r => r.Kind == RecentEntryKind.VaultItem && r.PublicId is not null));
        Assert.AreEqual(w.TeamVaultId, start.Recent[0].VaultId);
        Assert.AreEqual(ItemType.Login, start.Recent[0].ItemType);
        Assert.AreEqual(2, start.VaultCount);
        Assert.AreEqual(3, start.EntryCount);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task An_entry_out_of_reach_is_no_longer_listed()
    {
        var w = await SeedAsync();
        await using var _ = w.Provider;
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
        {
            await scope.ServiceProvider.GetRequiredService<IVaultService>()
                .RevokeShareAsync(w.Admin, w.TenantId, w.TeamVaultId, PrincipalType.User, w.Member);
        }

        var start = await StartAsync(w, w.Member);

        CollectionAssert.AreEqual(new[] { "Library" }, start.Recent.Select(r => r.Name).ToList());
        Assert.AreEqual(1, start.VaultCount);
        Assert.AreEqual(1, start.EntryCount);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task What_runs_out_soon_is_listed_for_who_may_renew_it()
    {
        var w = await SeedAsync();
        await using var _ = w.Provider;
        var now = DateTimeOffset.UtcNow;
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
        {
            var projects = scope.ServiceProvider.GetRequiredService<IProjectService>();
            var secrets = scope.ServiceProvider.GetRequiredService<ISoftwareSecretService>();
            var shop = await projects.CreateAsync(w.TenantId, "Shop", w.Admin);
            var environment = (await secrets.ListEnvironmentsAsync(w.TenantId, shop))[0].Name;
            foreach (var (key, due) in new[] { ("Overdue", now.AddDays(-3)), ("Soon", now.AddDays(10)), ("Later", now.AddDays(IStartPageService.AttentionDays + 5)) })
            {
                await secrets.StoreAsync(new StoreSoftwareSecretCommand(w.TenantId, shop, environment, key, "v", w.Admin));
                await secrets.SetValueRotationAsync(w.TenantId, shop, key, environment, due, null, w.Admin);
            }

            await scope.ServiceProvider.GetRequiredService<ISoftwareClientTokenService>()
                .IssueAsync(new IssueSoftwareClientTokenCommand(w.TenantId, shop, environment, "server", now.AddDays(5), w.Admin));
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Member))
        {
            var tokens = scope.ServiceProvider.GetRequiredService<IAgentTokenService>();
            await tokens.IssueAsync(new IssueAgentTokenCommand(w.Member, w.TenantId, "laptop", AgentScopes.VaultList, [], ExpiresAt: now.AddDays(4), AllAgentVaults: true));
            await tokens.IssueAsync(new IssueAgentTokenCommand(w.Member, w.TenantId, "office", AgentScopes.VaultList, [], ExpiresAt: now.AddDays(80), AllAgentVaults: true));
        }

        var admin = await StartAsync(w, w.Admin);
        CollectionAssert.AreEqual(new[] { "Overdue", "server", "Soon" }, admin.Attention.Select(a => a.Name).ToList());
        Assert.IsTrue(admin.Attention.All(a => a is { Application: "Shop", ApplicationId: not null, Environment: { Length: > 0 } }));
        Assert.IsTrue(admin.Recent.Any(r => r is { Kind: RecentEntryKind.ApplicationKey, Name: "Soon", Container: "Shop" }));
        Assert.AreEqual(1, admin.ApplicationCount);

        // Without the right to manage applications: the member's own token only, nothing about keys.
        var member = await StartAsync(w, w.Member);
        CollectionAssert.AreEqual(new[] { "laptop" }, member.Attention.Select(a => a.Name).ToList());
        Assert.IsTrue(member.Recent.All(r => r.Kind == RecentEntryKind.VaultItem));
        Assert.AreEqual(2, member.AgentTokenCount);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Another_persons_start_page_is_refused()
    {
        var w = await SeedAsync();
        await using var _ = w.Provider;
        using var scope = ScopeFor(w.Provider, w.TenantId, w.Member);
        var service = scope.ServiceProvider.GetRequiredService<IStartPageService>();

        await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => service.GetAsync(w.Admin, w.TenantId));
        await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => service.GetAsync(w.Member, Guid.NewGuid()));
        Assert.AreEqual(new KeywardUserRoles(false, false, false), await service.GetRolesAsync(w.Member, w.TenantId));
    }

    [TestMethod, TestCategory("Unit")]
    public void Management_sections_are_offered_to_administrators_only()
    {
        KeywardUserRoles member = new(false, false, false), tenantAdmin = new(false, true, true), systemAdmin = new(true, true, true);

        CollectionAssert.AreEqual(new[] { KeywardSection.Groups }, Offered(member));
        CollectionAssert.AreEqual(new[] { KeywardSection.Groups, KeywardSection.EmergencyCopy, KeywardSection.DefaultEnvironments }, Offered(tenantAdmin));
        CollectionAssert.AreEqual(KeywardSections.Management.ToList(), Offered(systemAdmin));
        Assert.IsTrue(KeywardSections.Work.All(s => s.IsFor(member)));

        static List<KeywardSection> Offered(KeywardUserRoles roles) => [.. KeywardSections.Management.Where(s => s.IsFor(roles))];
    }

    [TestMethod, TestCategory("Unit")]
    public void Every_section_has_a_page_of_its_own()
    {
        var routes = Enum.GetValues<KeywardSection>().Select(s => s.Route()).ToList();
        var pages = typeof(KeywardRoutes).Assembly.GetTypes()
            .SelectMany(t => t.GetCustomAttributes(typeof(Microsoft.AspNetCore.Components.RouteAttribute), false))
            .Select(r => ((Microsoft.AspNetCore.Components.RouteAttribute)r).Template).ToHashSet();

        Assert.HasCount(routes.Count, routes.Distinct().ToList());
        Assert.IsEmpty(routes.Where(r => !pages.Contains(r)).ToList());
    }

    private static async Task<StartPageData> StartAsync(World w, Guid userId)
    {
        using var scope = ScopeFor(w.Provider, w.TenantId, userId);
        return await scope.ServiceProvider.GetRequiredService<IStartPageService>().GetAsync(userId, w.TenantId);
    }

    private static IServiceScope ScopeFor(ServiceProvider provider, Guid tenantId, Guid userId)
    {
        var scope = provider.CreateScope();
        scope.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(tenantId);
        scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(userId);
        return scope;
    }
}

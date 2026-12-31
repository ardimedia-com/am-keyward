using System.Security.Claims;
using System.Security.Cryptography;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Infrastructure;
using Am.Keyward.Infrastructure.Persistence;
using Am.Keyward.Core.Support;
using Am.Keyward.Ui.Blazor;
using Am.Keyward.Ui.Blazor.Vaults;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.JSInterop;
using NSubstitute;

namespace Am.Keyward.Tests;

/// <summary>
/// Tenant ("team") vaults shared via grants: the creator has Manage, a grantee gets exactly the granted
/// permission, a non-grantee is denied, and another tenant cannot see the vault at all.
/// </summary>
[TestClass]
public class VaultSharingTests
{
    // The row of a person or group that has access, in the area «Share».
    private const string ShareRow = "share-principal";

    // The notice for a link that opens nothing (the English default text).
    private const string NotAvailable = "This entry no longer exists, or you have no access to it.";

    private static readonly string ConnectionString = TestConfig.ConnectionString;

    [TestMethod, TestCategory("Integration")]
    public async Task Tenant_vault_is_accessible_only_through_grants()
    {
        await using var provider = BuildProvider();
        if (!await CanConnectAsync(provider))
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        var tenantId = Guid.NewGuid();
        var creator = Guid.NewGuid();
        var grantee = Guid.NewGuid();
        var outsider = Guid.NewGuid();

        // creator and grantee are members of the tenant; the outsider is not. Team-vault access requires
        // tenant membership, so the participants must actually be members.
        using (var seed = ScopeFor(provider, tenantId, creator))
        {
            var db = seed.ServiceProvider.GetRequiredService<KeywardDbContext>();
            db.Tenants.Add(new Am.Keyward.Core.Domain.Identity.Tenant(tenantId, "system", isSystemTenant: true, DateTimeOffset.UtcNow));
            db.TenantMemberships.Add(new Am.Keyward.Core.Domain.Identity.TenantMembership(Guid.NewGuid(), tenantId, creator, TenantRole.Member, DateTimeOffset.UtcNow));
            db.TenantMemberships.Add(new Am.Keyward.Core.Domain.Identity.TenantMembership(Guid.NewGuid(), tenantId, grantee, TenantRole.Member, DateTimeOffset.UtcNow));
            await db.SaveChangesAsync();
        }

        Guid vaultId, itemId;
        using (var scope = ScopeFor(provider, tenantId, creator))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            vaultId = await vaults.CreateTenantVaultAsync(new CreateTenantVaultCommand(creator, tenantId, "Team Vault"));
            itemId = await vaults.AddItemAsync(new AddVaultItemCommand(creator, vaultId, null, ItemType.Login, "Shared login", "team-secret"));
            Assert.AreEqual("team-secret", await vaults.ReadItemAsync(creator, itemId));
        }

        // Before sharing: the grantee is in the tenant but has no grant -> denied; sees no shared vaults.
        using (var scope = ScopeFor(provider, tenantId, grantee))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => vaults.ReadItemAsync(grantee, itemId));
            Assert.IsEmpty(await vaults.ListSharedVaultsAsync(grantee, tenantId));
        }

        // Creator (Manage) shares Read with the grantee.
        using (var scope = ScopeFor(provider, tenantId, creator))
        {
            await scope.ServiceProvider.GetRequiredService<IVaultService>()
                .ShareWithUserAsync(new ShareVaultWithUserCommand(creator, tenantId, vaultId, grantee, Permission.Read));
        }

        // Grantee can now read, sees the shared vault, but cannot write (only Read was granted).
        using (var scope = ScopeFor(provider, tenantId, grantee))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            Assert.AreEqual("team-secret", await vaults.ReadItemAsync(grantee, itemId));
            Assert.IsTrue((await vaults.ListSharedVaultsAsync(grantee, tenantId)).Any(v => v.Id == vaultId));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() =>
                vaults.AddItemAsync(new AddVaultItemCommand(grantee, vaultId, null, ItemType.Generic, "x", "y")));
        }

        // A user with no grant is denied.
        using (var scope = ScopeFor(provider, tenantId, outsider))
        {
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() =>
                scope.ServiceProvider.GetRequiredService<IVaultService>().ReadItemAsync(outsider, itemId));
        }

        // Another tenant cannot even see the vault or its item (isolation boundary).
        using (var scope = ScopeFor(provider, Guid.NewGuid(), outsider))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            Assert.IsNull(await vaults.ReadItemAsync(outsider, itemId));
            Assert.IsEmpty(await vaults.ListSharedVaultsAsync(outsider, scope.ServiceProvider.GetRequiredService<ICurrentTenant>().TenantId!.Value));
        }
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Share_and_folder_guards_reject_foreign_targets()
    {
        await using var provider = BuildProvider();
        if (!await CanConnectAsync(provider))
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        var tenantId = Guid.NewGuid();
        var creator = Guid.NewGuid();
        var foreignUser = Guid.NewGuid();

        using (var seed = ScopeFor(provider, tenantId, creator))
        {
            var db = seed.ServiceProvider.GetRequiredService<KeywardDbContext>();
            db.Tenants.Add(new Am.Keyward.Core.Domain.Identity.Tenant(tenantId, "guards", isSystemTenant: false, DateTimeOffset.UtcNow));
            db.TenantMemberships.Add(new Am.Keyward.Core.Domain.Identity.TenantMembership(Guid.NewGuid(), tenantId, creator, TenantRole.Member, DateTimeOffset.UtcNow));
            await db.SaveChangesAsync();
        }

        using var scope = ScopeFor(provider, tenantId, creator);
        var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
        var vaultA = await vaults.CreateTenantVaultAsync(new CreateTenantVaultCommand(creator, tenantId, "Vault A"));
        var vaultB = await vaults.CreateTenantVaultAsync(new CreateTenantVaultCommand(creator, tenantId, "Vault B"));
        var folderInB = await vaults.AddFolderAsync(new AddVaultFolderCommand(creator, vaultB, "Folder in B"));

        // A grant to a user who is not a member of the tenant is refused.
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            vaults.ShareWithUserAsync(new ShareVaultWithUserCommand(creator, tenantId, vaultA, foreignUser, Permission.Read)));

        // An item cannot be placed into a folder of another vault — neither on create nor on update.
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            vaults.AddItemAsync(new AddVaultItemCommand(creator, vaultA, folderInB, ItemType.Generic, "x", "y")));

        var itemId = await vaults.AddItemAsync(new AddVaultItemCommand(creator, vaultA, null, ItemType.Generic, "x", "y"));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            vaults.UpdateItemAsync(new UpdateVaultItemCommand(creator, itemId, "x", folderInB, "y")));
    }

    /// <summary>The vault page of a user who may only read the shared vault: opening an entry by its link, and the vault itself.</summary>
    [TestMethod, TestCategory("Integration")]
    [DataRow(true, DisplayName = "by the link of an entry")]
    [DataRow(false, DisplayName = "the only vault opens by itself")]
    public async Task Vault_page_opens_for_a_user_who_may_only_read(bool byLink)
    {
        var tenantId = Guid.NewGuid();
        var creator = Guid.NewGuid();
        var reader = Guid.NewGuid();
        var writer = Guid.NewGuid();
        var outsider = Guid.NewGuid();
        await using var provider = BuildProvider(services =>
        {
            services.AddLogging();
            services.AddKeywardUi();
            var workspace = Substitute.For<IKeywardWorkspaceContext>();
            workspace.TenantId.Returns(tenantId);
            services.AddScoped(_ => workspace);
            services.AddScoped<NavigationManager, FixedNavigation>();
            services.AddScoped<AuthenticationStateProvider, SignedIn>();
            services.AddScoped(_ => Substitute.For<IJSRuntime>());
        });
        if (!await CanConnectAsync(provider))
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        using (var seed = ScopeFor(provider, tenantId, creator))
        {
            var db = seed.ServiceProvider.GetRequiredService<KeywardDbContext>();
            db.Tenants.Add(new Am.Keyward.Core.Domain.Identity.Tenant(tenantId, "readers", isSystemTenant: true, DateTimeOffset.UtcNow));
            foreach (var member in new[] { creator, reader, writer, outsider })
            {
                db.TenantMemberships.Add(new Am.Keyward.Core.Domain.Identity.TenantMembership(Guid.NewGuid(), tenantId, member, TenantRole.Member, DateTimeOffset.UtcNow));
            }

            await db.SaveChangesAsync();
        }

        Guid publicId;
        using (var scope = ScopeFor(provider, tenantId, creator))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            var vaultId = await vaults.CreateTenantVaultAsync(new CreateTenantVaultCommand(creator, tenantId, "Team Vault"));
            var itemId = await vaults.AddItemAsync(new AddVaultItemCommand(creator, vaultId, null, ItemType.Generic, "Parcel portal", "team-secret"));
            publicId = (await vaults.GetItemAsync(creator, itemId))!.PublicId;
            await vaults.ShareWithUserAsync(new ShareVaultWithUserCommand(creator, tenantId, vaultId, reader, Permission.Read));
            await vaults.ShareWithUserAsync(new ShareVaultWithUserCommand(creator, tenantId, vaultId, writer, Permission.Write));
        }

        var page = await RenderAsync<VaultWorkspace>(reader);
        Assert.Contains("Parcel portal", page);

        // What changes entries is offered to who may write, not to a reader.
        string[] changes = byLink ? ["add-entry", "item-move", "btn-danger", "draggable=\"true\""] : ["add-entry", "draggable=\"true\""];
        var asWriter = await RenderAsync<VaultWorkspace>(writer);
        foreach (var change in changes)
        {
            Assert.Contains(change, asWriter);
            Assert.DoesNotContain(change, page);
        }

        if (byLink)
        {
            // No access and no such entry read the same: a notice, never whether the entry exists.
            Assert.Contains(NotAvailable, await RenderAsync<VaultWorkspace>(outsider));
            publicId = Guid.NewGuid();
            Assert.Contains(NotAvailable, await RenderAsync<VaultWorkspace>(reader));
        }
        else
        {
            // Sharing, renaming and deleting are for who manages the vault; the page of a reader does not offer them.
            var asManager = await RenderAsync<VaultSettings>(creator);
            var asReader = await RenderAsync<VaultSettings>(reader);
            Assert.Contains(ShareRow, asManager);
            Assert.DoesNotContain(ShareRow, asReader);
            Assert.Contains("danger-zone", asManager);
            Assert.DoesNotContain("danger-zone", asReader);

            // Folders and import need Write; a reader has no settings at all and gets the entries.
            Assert.Contains("kw-file-drop", await RenderAsync<VaultSettings>(writer));
            Assert.DoesNotContain("kw-file-drop", asReader);
            Assert.Contains("entries-list", asReader);
        }

        async Task<string> RenderAsync<TPage>(Guid userId) where TPage : VaultWorkspace
        {
            await using var scope = (AsyncServiceScope)ScopeFor(provider, tenantId, userId);
            var shared = await scope.ServiceProvider.GetRequiredService<IVaultService>().ListSharedVaultsAsync(userId, tenantId);
            Assert.AreEqual(userId == outsider ? 0 : 1, shared.Count);
            Assert.IsTrue(shared.All(v => v.CanManage == (userId == creator) && v.CanWrite == (userId != reader)));
            ((FixedNavigation)scope.ServiceProvider.GetRequiredService<NavigationManager>())
                .Open(byLink ? $"vaults?{KeywardRoutes.ItemQueryParam}={Base62Guid.Encode(publicId)}" : "vaults");
            await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
            return await renderer.Dispatcher.InvokeAsync(async () => (await renderer.RenderComponentAsync<TPage>()).ToHtmlString());
        }
    }

    private static ServiceProvider BuildProvider(Action<IServiceCollection>? more = null)
    {
        var services = new ServiceCollection();
        services.AddKeyward(ConnectionString, RandomNumberGenerator.GetBytes(32), "test-kek:v1");
        more?.Invoke(services);
        return services.BuildServiceProvider();
    }

    private static async Task<bool> CanConnectAsync(ServiceProvider provider)
    {
        using var scope = provider.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<KeywardDbContext>().Database.CanConnectAsync();
    }

    private static IServiceScope ScopeFor(ServiceProvider provider, Guid tenantId, Guid userId)
    {
        var scope = provider.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(tenantId);
        scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(userId);
        return scope;
    }

    // The page on its tab «Vault settings», which a static render cannot click.
    private sealed class VaultSettings : VaultWorkspace
    {
        public VaultSettings() => typeof(VaultWorkspace)
            .GetField("vaultTab", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.SetValue(this, "settings");
    }

    private sealed class SignedIn : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity("test"))));
    }

    private sealed class FixedNavigation : NavigationManager
    {
        public FixedNavigation() => this.Initialize("https://keyward.test/", "https://keyward.test/");

        public void Open(string relativeUri) => this.Uri = this.ToAbsoluteUri(relativeUri).ToString();

        protected override void NavigateToCore(string uri, NavigationOptions options) => this.Open(uri);
    }
}

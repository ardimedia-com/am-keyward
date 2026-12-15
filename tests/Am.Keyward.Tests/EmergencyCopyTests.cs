using System.Security.Cryptography;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.Identity;
using Am.Keyward.Infrastructure;
using Am.Keyward.Infrastructure.Kdbx;
using Am.Keyward.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Am.Keyward.Tests;

/// <summary>
/// The emergency copy (T2352 A+): a tenant admin downloads every team vault (folders as groups) and the Production
/// application values as a KDBX 4 file under a passphrase of its own; the file opens with the passphrase and nothing
/// else; personal vaults stay out; every copy is audited and mailed. The nightly copy uses a stored passphrase
/// (encrypted with the KEK), writes a file that is read back before it counts, and keeps the last N copies.
/// </summary>
[TestClass]
public class EmergencyCopyTests
{
    private static readonly string ConnectionString = TestConfig.ConnectionString;
    private const string Passphrase = "correct-horse-battery-staple-42";

    private sealed record World(ServiceProvider Provider, Guid TenantId, Guid Admin, Guid Member, string Directory, CapturingPresenter Mail);

    private sealed class CapturingPresenter : IKeywardAlertPresenter
    {
        public List<(int Recipients, KeywardEmergencyCopyLine Line)> Copies { get; } = [];

        public Task<int> NotifyTokenAlertsAsync(Guid tenantId, bool monitoring, IReadOnlyList<KeywardAlertRecipient> recipients, IReadOnlyList<KeywardTokenAlertLine> lines, CancellationToken ct = default) => Task.FromResult(0);

        public Task<int> NotifyTokenExpiryAsync(Guid tenantId, IReadOnlyList<KeywardAlertRecipient> recipients, IReadOnlyList<KeywardTokenExpiryLine> lines, CancellationToken ct = default) => Task.FromResult(0);

        public Task<int> NotifySecretExpiryAsync(Guid tenantId, IReadOnlyList<KeywardAlertRecipient> recipients, IReadOnlyList<KeywardSecretExpiryLine> lines, CancellationToken ct = default) => Task.FromResult(0);

        public Task<int> NotifyEmergencyCopyAsync(Guid tenantId, IReadOnlyList<KeywardAlertRecipient> recipients, KeywardEmergencyCopyLine line, CancellationToken ct = default)
        {
            lock (Copies)
            {
                Copies.Add((recipients.Count, line));
            }

            return Task.FromResult(recipients.Count);
        }
    }

    private static async Task<World?> SeedAsync()
    {
        var directory = Path.Combine(Path.GetTempPath(), "keyward-emergency-copy-tests", Guid.NewGuid().ToString("N"));
        var mail = new CapturingPresenter();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddKeyward(ConnectionString, RandomNumberGenerator.GetBytes(32), "test-kek:v1");
        services.Configure<EmergencyCopyOptions>(o =>
        {
            o.Directory = directory;
            o.KeepCopies = 2;
            o.AesKdfRounds = 1_000; // fast for the test; the default is 2 million
        });
        services.AddSingleton<IKeywardAlertPresenter>(mail);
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
        var member = Guid.NewGuid();
        using (var seed = ScopeFor(provider, tenantId, admin))
        {
            var db = seed.ServiceProvider.GetRequiredService<KeywardDbContext>();
            db.Tenants.Add(new Tenant(tenantId, "Emergency AG", isSystemTenant: false, DateTimeOffset.UtcNow));
            foreach (var (id, name, role) in new[] { (admin, "Ada Admin", TenantRole.TenantAdmin), (member, "Max Member", TenantRole.Member) })
            {
                db.Users.Add(new AppUser(id, issuer: null, externalId: $"user-{id:N}", displayName: name, isSystemAdmin: false, DateTimeOffset.UtcNow));
                db.TenantMemberships.Add(new TenantMembership(Guid.NewGuid(), tenantId, id, role, DateTimeOffset.UtcNow));
            }

            await db.SaveChangesAsync();
        }

        // The member owns a team vault the admin holds no grant on, with a folder tree, and a personal vault.
        using (var scope = ScopeFor(provider, tenantId, member))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            var it = await vaults.CreateTenantVaultAsync(new CreateTenantVaultCommand(member, tenantId, "IT"));
            var network = await vaults.AddFolderAsync(new AddVaultFolderCommand(member, it, "Network"));
            var firewalls = await vaults.AddFolderAsync(new AddVaultFolderCommand(member, it, "Firewalls", network));
            await vaults.AddItemAsync(new AddVaultItemCommand(member, it, firewalls, ItemType.Login, "Firewall HQ",
                LoginContent.ToJson("https://fw.example", "root", "fw-secret", "admin port 4118")));
            await vaults.AddItemAsync(new AddVaultItemCommand(member, it, null, ItemType.SecureNote, "Recovery codes", "1111 2222 3333"));

            var personal = await vaults.CreatePersonalVaultAsync(new CreatePersonalVaultCommand(member, "Mine"));
            await vaults.AddItemAsync(new AddVaultItemCommand(member, personal, null, ItemType.SecureNote, "Private note", "not for the copy"));
        }

        using (var scope = ScopeFor(provider, tenantId, admin))
        {
            var application = await scope.ServiceProvider.GetRequiredService<IProjectService>().CreateAsync(tenantId, "Billing", admin);
            var secrets = scope.ServiceProvider.GetRequiredService<ISoftwareSecretService>();
            await secrets.StoreAsync(new StoreSoftwareSecretCommand(tenantId, application, "Production", "Api:Key", "prod-key", admin));
            await secrets.StoreAsync(new StoreSoftwareSecretCommand(tenantId, application, "Development", "Api:Key", "dev-key", admin));
        }

        return new World(provider, tenantId, admin, member, directory, mail);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task A_tenant_admin_downloads_every_team_vault_and_the_production_values()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        using var scope = ScopeFor(w.Provider, w.TenantId, w.Admin);
        var file = await scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>().CreateAsync(w.Admin, w.TenantId, Passphrase);

        Assert.AreEqual(2, file.Entries);
        Assert.AreEqual(1, file.Values, "only Production by default");
        StringAssert.StartsWith(file.FileName, "keyward-emergency-ag-");
        StringAssert.EndsWith(file.FileName, ".kdbx");

        var document = KdbxReader.Read(file.Content, Passphrase);
        var firewall = document.Root.AllEntries().Single(e => e.Title == "Firewall HQ");
        Assert.AreEqual("root", firewall.UserName);
        Assert.AreEqual("fw-secret", firewall.Password);
        Assert.AreEqual("https://fw.example", firewall.Url);
        Assert.AreEqual("admin port 4118", firewall.Notes);
        var path = document.Root.Groups.Single(g => g.Name == "Vaults").Groups.Single(g => g.Name == "IT")
            .Groups.Single(g => g.Name == "Network").Groups.Single(g => g.Name == "Firewalls");
        Assert.AreEqual("Firewall HQ", path.Entries.Single().Title, "folders become groups");
        Assert.AreEqual("1111 2222 3333", document.Root.AllEntries().Single(e => e.Title == "Recovery codes").Notes);

        var value = document.Root.Groups.Single(g => g.Name == "Applications").Groups.Single(g => g.Name == "Billing")
            .Groups.Single(g => g.Name == "Production").Entries.Single();
        Assert.AreEqual("Api:Key", value.Title);
        Assert.AreEqual("prod-key", value.Password);
        Assert.IsFalse(document.Root.AllEntries().Any(e => e.Password == "dev-key"), "Development is not in the default copy");
        Assert.IsFalse(document.Root.AllEntries().Any(e => e.Title == "Private note"), "personal vaults are never part of a copy");

        Assert.ThrowsExactly<KdbxReader.KdbxAuthenticationException>(() => KdbxReader.Read(file.Content, Passphrase + "x"));

        var audit = await scope.ServiceProvider.GetRequiredService<KeywardDbContext>().AuditEntries.AsNoTracking()
            .Where(a => a.TenantId == w.TenantId && a.ResourceType == "EmergencyCopy").ToListAsync();
        Assert.AreEqual(AuditAction.Export, audit.Single().Action);
        Assert.AreEqual(ActorKind.User, audit.Single().ActorKind);
        Assert.IsNotNull(audit.Single().ActorPseudonymId);
        Assert.AreEqual("Download: 2 entries, 1 values", audit.Single().Reason);

        var mail = w.Mail.Copies.Single();
        Assert.AreEqual(1, mail.Recipients, "the tenant admins are told");
        Assert.IsTrue(mail.Line.Succeeded);
        Assert.IsFalse(mail.Line.Nightly);
        Assert.AreEqual("Ada Admin", mail.Line.ActorName);

        var status = await scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>().GetStatusAsync(w.Admin, w.TenantId);
        Assert.IsFalse(status.RecentRuns.Single().Nightly);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Members_and_short_passphrases_are_refused()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Member))
        {
            var copies = scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>();
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => copies.CreateAsync(w.Member, w.TenantId, Passphrase));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => copies.GetStatusAsync(w.Member, w.TenantId));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => copies.SetNightlyPassphraseAsync(w.Member, w.TenantId, Passphrase));
            await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(() => copies.CreateAsync(w.Admin, w.TenantId, Passphrase), "acting for someone else");
        }

        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
        {
            var copies = scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>();
            await Assert.ThrowsExactlyAsync<ArgumentException>(() => copies.CreateAsync(w.Admin, w.TenantId, "too-short"));
            await Assert.ThrowsExactlyAsync<ArgumentException>(() => copies.SetNightlyPassphraseAsync(w.Admin, w.TenantId, "   nineteen-chars-x   "));
        }

        Assert.IsEmpty(w.Mail.Copies);
    }

    [TestMethod, TestCategory("Integration")]
    public async Task The_nightly_copy_uses_the_stored_passphrase_and_keeps_the_last_copies()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        try
        {
            using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
            {
                var copies = scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>();
                await copies.SetNightlyPassphraseAsync(w.Admin, w.TenantId, Passphrase);

                var stored = await scope.ServiceProvider.GetRequiredService<KeywardDbContext>().EmergencyCopySettings.AsNoTracking().SingleAsync(s => s.TenantId == w.TenantId);
                Assert.AreEqual("test-kek:v1", stored.Passphrase.KekId, "sealed by the KEK");
                Assert.AreEqual(-1, stored.Passphrase.Ciphertext.AsSpan().IndexOf(System.Text.Encoding.UTF8.GetBytes(Passphrase)), "never in plain text");

                var status = await copies.GetStatusAsync(w.Admin, w.TenantId);
                Assert.IsTrue(status.PassphraseStored);
                Assert.AreEqual("Ada Admin", status.PassphraseUpdatedBy);
            }

            // Three older copies lie in the directory; two are kept.
            var prefix = EmergencyCopyService.FilePrefix("Emergency AG", w.TenantId);
            Directory.CreateDirectory(w.Directory);
            foreach (var day in new[] { "2026-01-01", "2026-01-02", "2026-01-03" })
            {
                await File.WriteAllBytesAsync(Path.Combine(w.Directory, $"{prefix}{day}-0200.kdbx"), [1, 2, 3]);
            }

            var other = Path.Combine(w.Directory, "keyward-someone-else-12345678-2026-01-01-0200.kdbx");
            await File.WriteAllBytesAsync(other, [1]);

            using (var night = w.Provider.CreateScope())
            {
                night.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(w.TenantId);
                var service = night.ServiceProvider.GetRequiredService<EmergencyCopyService>();
                Assert.IsFalse(service.HasCopyOfToday(w.Directory, w.TenantId, DateTimeOffset.UtcNow));

                var result = await service.WriteNightlyAsync(w.TenantId, CancellationToken.None);
                Assert.IsTrue(result.Written, result.Error);
                Assert.AreEqual(2, result.Entries);
                Assert.AreEqual(1, result.Values);
                Assert.AreEqual(2, result.Deleted);
                Assert.IsTrue(service.HasCopyOfToday(w.Directory, w.TenantId, DateTimeOffset.UtcNow));

                var document = KdbxReader.Read(await File.ReadAllBytesAsync(Path.Combine(w.Directory, result.FileName!)), Passphrase);
                Assert.AreEqual("fw-secret", document.Root.AllEntries().Single(e => e.Title == "Firewall HQ").Password);
            }

            var left = Directory.GetFiles(w.Directory).Select(Path.GetFileName).Order(StringComparer.Ordinal).ToList();
            Assert.HasCount(3, left, string.Join(", ", left));
            CollectionAssert.Contains(left, $"{prefix}2026-01-03-0200.kdbx", "the newest older copy stays");
            CollectionAssert.Contains(left, Path.GetFileName(other), "another tenant's copies are not touched");
            Assert.IsFalse(left.Any(f => f!.EndsWith(".tmp", StringComparison.Ordinal)));

            using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
            {
                var db = scope.ServiceProvider.GetRequiredService<KeywardDbContext>();
                var nightly = await db.AuditEntries.AsNoTracking()
                    .Where(a => a.TenantId == w.TenantId && a.ResourceType == "EmergencyCopy").SingleAsync();
                Assert.AreEqual(ActorKind.System, nightly.ActorKind, "a system action");
                StringAssert.StartsWith(nightly.Reason, "Nightly: 2 entries, 1 values → keyward-emergency-ag-");
                Assert.IsTrue(await db.AuditEntries.AnyAsync(a => a.TenantId == w.TenantId && a.ResourceType == "EmergencyCopySetting" && a.Action == AuditAction.Update));

                var status = await scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>().GetStatusAsync(w.Admin, w.TenantId);
                Assert.IsTrue(status.RecentRuns.Single().Nightly);

                await scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>().SetNightlyPassphraseAsync(w.Admin, w.TenantId, null);
                Assert.IsFalse(await db.EmergencyCopySettings.AnyAsync(s => s.TenantId == w.TenantId));
            }

            Assert.IsEmpty(w.Mail.Copies, "a nightly copy that worked is only audited");
        }
        finally
        {
            if (Directory.Exists(w.Directory))
            {
                Directory.Delete(w.Directory, recursive: true);
            }
        }
    }

    [TestMethod, TestCategory("Integration")]
    public async Task A_failed_nightly_copy_is_mailed_and_leaves_no_file()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
        {
            await scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>().SetNightlyPassphraseAsync(w.Admin, w.TenantId, Passphrase);
        }

        // A FILE where the directory should be: the copy cannot be written.
        Directory.CreateDirectory(Path.GetDirectoryName(w.Directory)!);
        await File.WriteAllBytesAsync(w.Directory, [0]);
        try
        {
            using var night = w.Provider.CreateScope();
            night.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(w.TenantId);
            var result = await night.ServiceProvider.GetRequiredService<EmergencyCopyService>().WriteNightlyAsync(w.TenantId, CancellationToken.None);

            Assert.IsFalse(result.Written);
            Assert.IsNotNull(result.Error);
            var mail = w.Mail.Copies.Single();
            Assert.IsFalse(mail.Line.Succeeded);
            Assert.IsTrue(mail.Line.Nightly);
            Assert.AreEqual(1, mail.Recipients);
        }
        finally
        {
            File.Delete(w.Directory);
            await RemovePassphraseAsync(w);
        }
    }

    [TestMethod, TestCategory("Integration")]
    public async Task The_background_job_writes_one_copy_per_tenant_and_day()
    {
        var w = await SeedAsync();
        if (w is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        await using var _ = w.Provider;
        try
        {
            using (var scope = ScopeFor(w.Provider, w.TenantId, w.Admin))
            {
                await scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>().SetNightlyPassphraseAsync(w.Admin, w.TenantId, Passphrase);
            }

            var job = ActivatorUtilities.CreateInstance<EmergencyCopyBackgroundService>(w.Provider);
            var prefix = EmergencyCopyService.FilePrefix("Emergency AG", w.TenantId);

            Assert.IsGreaterThanOrEqualTo(1, await job.RunOnceAsync(CancellationToken.None, ignoreHour: true));
            Assert.HasCount(1, Directory.GetFiles(w.Directory, $"{prefix}*.kdbx"));

            await job.RunOnceAsync(CancellationToken.None, ignoreHour: true);
            Assert.HasCount(1, Directory.GetFiles(w.Directory, $"{prefix}*.kdbx"), "one copy per day: the next check skips the tenant");

            // Even with the file gone (or the directory unlistable), the same process writes no second copy that day.
            foreach (var file in Directory.GetFiles(w.Directory))
            {
                File.Delete(file);
            }

            Assert.AreEqual(0, await job.RunOnceAsync(CancellationToken.None, ignoreHour: true), "the job remembers today's copy");

            // A fresh process (restart) finds today's copy by the tenant id, whatever name the file carries.
            var local = DateTime.Now; // the test host has no other time zone configured
            await File.WriteAllBytesAsync(Path.Combine(w.Directory, $"keyward-renamed-tenant-{w.TenantId.ToString("N")[..8]}-{local:yyyy-MM-dd}-0100.kdbx"), [1]);
            var restarted = ActivatorUtilities.CreateInstance<EmergencyCopyBackgroundService>(w.Provider);
            Assert.AreEqual(0, await restarted.RunOnceAsync(CancellationToken.None, ignoreHour: true), "today's copy under another name counts");
        }
        finally
        {
            await RemovePassphraseAsync(w);
            if (Directory.Exists(w.Directory))
            {
                Directory.Delete(w.Directory, recursive: true);
            }
        }
    }

    // The test database outlives the test: leave no stored passphrase behind for the next background-job run.
    private static async Task RemovePassphraseAsync(World w)
    {
        using var scope = ScopeFor(w.Provider, w.TenantId, w.Admin);
        await scope.ServiceProvider.GetRequiredService<IEmergencyCopyService>().SetNightlyPassphraseAsync(w.Admin, w.TenantId, null);
    }

    [TestMethod]
    public void Generated_passphrases_are_long_and_free_of_look_alikes()
    {
        var passphrase = EmergencyCopyPolicy.Generate();
        Assert.AreEqual(35, passphrase.Length);
        Assert.IsGreaterThanOrEqualTo(EmergencyCopyPolicy.MinPassphraseLength, passphrase.Length);
        Assert.IsFalse(passphrase.Any(c => "0O1lI".Contains(c)));
        Assert.AreNotEqual(passphrase, EmergencyCopyPolicy.Generate());
        EmergencyCopyPolicy.EnsureStrong(passphrase);
        Assert.ThrowsExactly<ArgumentException>(() => EmergencyCopyPolicy.EnsureStrong(new string('x', 19)));
    }

    [TestMethod]
    public void File_prefix_is_a_safe_slug_with_the_tenant_id()
    {
        var id = Guid.Parse("0123456789abcdef0123456789abcdef");
        Assert.AreEqual("keyward-bvd-druck-verlag-ag-01234567-", EmergencyCopyService.FilePrefix("BVD Druck+Verlag AG", id));
        Assert.AreEqual("keyward-tenant-01234567-", EmergencyCopyService.FilePrefix("äöü", id));
    }

    private static IServiceScope ScopeFor(ServiceProvider provider, Guid tenantId, Guid userId)
    {
        var scope = provider.CreateScope();
        scope.ServiceProvider.GetRequiredService<ITenantScopeSetter>().SetTenant(tenantId);
        scope.ServiceProvider.GetRequiredService<IUserScopeSetter>().SetUser(userId);
        return scope;
    }
}

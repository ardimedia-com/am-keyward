using System.Net.Http.Headers;
using Am.Keyward.Contracts;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.Agent;
using Am.Keyward.Infrastructure.Persistence;
using Am.Keyward.Mcp;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static Am.Keyward.Tests.AgentApiTests;

namespace Am.Keyward.Tests;

/// <summary>
/// The MCP tools against the real agent API (in-memory server): the assistant can find, store and change entries,
/// and a secret travels only to the clipboard — no tool answer ever contains a secret value.
/// </summary>
[TestClass]
public class McpToolsTests
{
    [TestMethod, TestCategory("Integration")]
    public async Task Tools_store_find_update_and_reveal_without_ever_answering_with_a_secret()
    {
        await using var app = await StartAsync();
        if (app is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        var tenantId = Guid.NewGuid();
        var owner = Guid.NewGuid();
        await SeedTenantAsync(app.Services, tenantId, owner);
        Guid vault;
        using (var scope = ScopeFor(app.Services, tenantId, owner))
        {
            var vaults = scope.ServiceProvider.GetRequiredService<IVaultService>();
            vault = await vaults.CreateTenantVaultAsync(new CreateTenantVaultCommand(owner, tenantId, "BVD IT – Integrations"));
            await vaults.SetAgentAccessAsync(owner, vault, allowed: true);
        }

        var http = app.GetTestClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            await IssueAsync(app.Services, tenantId, owner, vault, AgentScopes.VaultList | AgentScopes.VaultRead | AgentScopes.VaultWrite | AgentScopes.VaultReveal));
        var clipboard = new FakeClipboard();
        var tools = new KeywardTools(new KeywardAgentClient(http), clipboard);
        var answers = new List<string>();
        async Task<string> Say(Task<string> call) { var answer = await call; answers.Add(answer); return answer; }

        StringAssert.Contains(await Say(tools.ListVaultsAsync(default)), "BVD IT – Integrations");

        var stored = await Say(tools.CreateLoginAsync(vault, "CH-Post API", "https://api.post.ch", "bvd-client", "first-secret", "from the e-mail"));
        StringAssert.StartsWith(stored, "Stored: ");
        StringAssert.Contains(stored, "/amkeyward/e/");
        await Say(tools.CreateItemAsync(vault, "ApiCredential", "DHL key", "dhl-secret"));
        StringAssert.Contains(await Say(tools.CreateItemAsync(vault, "Password", "x", "y")), "400");

        var found = await Say(tools.SearchAsync("post", default));
        StringAssert.Contains(found, "CH-Post API");
        var itemId = Guid.Parse(found.Split('(')[1].Split(',')[0]);

        StringAssert.Contains(await Say(tools.ListItemsAsync(vault, default)), "DHL key");
        StringAssert.StartsWith(await Say(tools.MoveItemAsync(itemId, vault)), "Moved: ");
        var item = await Say(tools.GetItemAsync(itemId, default));
        StringAssert.Contains(item, "User name: ⟦bvd-client⟧");

        // The version from get_item is required; a stale version is refused.
        var version = Guid.Parse(item.Split("Version: ")[1].Split('\n')[0].Trim());
        StringAssert.StartsWith(await Say(tools.UpdateItemAsync(itemId, version, password: "second-secret")), "Updated: ");
        StringAssert.Contains(await Say(tools.UpdateItemAsync(itemId, Guid.NewGuid(), password: "third")), "412");

        // Reveal: pending until the person approves, then once — to the clipboard only.
        var requested = await Say(tools.RequestRevealAsync(itemId, "Password", "configure the CH-Post client", default));
        var requestId = Guid.Parse(requested.Split(' ')[2]);
        // The person may simply open the entry and copy the value there: the answer carries the entry link.
        StringAssert.Contains(requested, "/amkeyward/e/");
        // The person approves on «AI agent tokens»: the answer carries that page in full and the deadline in local time.
        StringAssert.Contains(requested, KeywardApiDefaults.AgentTokensPath);
        StringAssert.Contains(requested, "local time");
        var pending = await Say(tools.ConsumeRevealAsync(requestId, default));
        StringAssert.Contains(pending, "Not approved yet");
        StringAssert.Contains(pending, KeywardApiDefaults.AgentTokensPath);
        Assert.IsNull(clipboard.Value);

        using (var scope = ScopeFor(app.Services, tenantId, owner))
        {
            await scope.ServiceProvider.GetRequiredService<IRevealRequestService>().ApproveAsync(owner, tenantId, requestId);
        }

        StringAssert.Contains(await Say(tools.ConsumeRevealAsync(requestId, default)), "on the clipboard");
        Assert.AreEqual("second-secret", clipboard.Value);
        Assert.AreEqual(KeywardTools.ClipboardLifetime, clipboard.ClearAfter);
        StringAssert.Contains(await Say(tools.ConsumeRevealAsync(requestId, default)), "Consumed");

        foreach (var answer in answers)
        {
            foreach (var secret in new[] { "first-secret", "second-secret", "dhl-secret" })
            {
                Assert.DoesNotContain(secret, answer, $"A tool answered with a secret: {answer}");
            }
        }
    }

    [TestMethod, TestCategory("Integration")]
    public async Task Application_tools_set_up_an_application_and_never_answer_with_a_value()
    {
        await using var app = await StartAsync();
        if (app is null)
        {
            Assert.Inconclusive("SQL Server not reachable — skipping integration test.");
            return;
        }

        var tenantId = Guid.NewGuid();
        var owner = Guid.NewGuid();
        await SeedTenantAsync(app.Services, tenantId, owner);
        string token;
        using (var scope = ScopeFor(app.Services, tenantId, owner))
        {
            // Managing applications needs a user who may manage the software side.
            var db = scope.ServiceProvider.GetRequiredService<KeywardDbContext>();
            (await db.Users.SingleAsync(u => u.Id == owner)).GrantSoftwareManager();
            await db.SaveChangesAsync();
            token = (await scope.ServiceProvider.GetRequiredService<IAgentTokenService>().IssueAsync(new IssueAgentTokenCommand(
                owner, tenantId, "claude", AgentScopes.ManageApplications, [], MayCreateApplications: true))).Token;
        }

        var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://keyward.example");
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var tools = new KeywardTools(new KeywardAgentClient(http), new FakeClipboard());
        var answers = new List<string>();
        async Task<string> Say(Task<string> call) { var answer = await call; answers.Add(answer); return answer; }

        StringAssert.Contains(await Say(tools.ListApplicationsAsync(default)), "No application");
        var created = await Say(tools.CreateApplicationAsync("Am.PionexCom.Cmd.BotWatch", ["Production"]));
        StringAssert.StartsWith(created, "Created.");
        StringAssert.Contains(created, "https://keyward.example/amkeyward/applications?app=");
        StringAssert.Contains(created, "&tab=tokens");
        var applicationId = Guid.Parse(created.Split('(')[1].Split(')')[0]);

        StringAssert.Contains(await Say(tools.AddEnvironmentAsync(applicationId, "Staging")), "Staging");
        StringAssert.Contains(await Say(tools.CreateSecretKeyAsync(applicationId, "PionexOwnerBotWatch:ApiKey")), "not set yet");

        // The first value creates the key, the second replaces it (the tool sends the current version as If-Match).
        var firstSet = await Say(tools.SetSecretValueAsync(applicationId, "PionexOwnerBotWatch:ApiSecret", "Production", "first-app-secret"));
        StringAssert.Contains(firstSet, "set (version");
        // The link for the person goes to the key in that environment, still encoded after the MCP made it absolute.
        StringAssert.Contains(firstSet, $"https://keyward.example/amkeyward/applications?app={applicationId}&tab=data&key=PionexOwnerBotWatch%3AApiSecret&env=Production");
        StringAssert.Contains(await Say(tools.SetSecretValueAsync(applicationId, "PionexOwnerBotWatch:ApiSecret", "Production", "second-app-secret")), "set (version");
        StringAssert.Contains(await Say(tools.SetSecretValueAsync(applicationId, "PionexOwnerBotWatch:ApiKey", "Production", "first-app-key")), "set (version");
        StringAssert.Contains(await Say(tools.SetSecretValueAsync(applicationId, "PionexOwnerBotWatch:ApiKey", "Nowhere", "x")), "400");

        var listed = await Say(tools.ListApplicationsAsync(default));
        StringAssert.Contains(listed, "⟦PionexOwnerBotWatch:ApiSecret⟧: ");
        StringAssert.Contains(listed, "⟦Production⟧=set");
        StringAssert.Contains(listed, "⟦Staging⟧=not set");
        StringAssert.Contains(await Say(tools.ListAppTokensAsync(applicationId, default)), "Pending");
        StringAssert.Contains(await Say(tools.GetAppStatisticsAsync(applicationId, 7)), "No access recorded");

        foreach (var answer in answers)
        {
            foreach (var secret in new[] { "first-app-secret", "second-app-secret", "first-app-key" })
            {
                Assert.DoesNotContain(secret, answer, $"A tool answered with a value: {answer}");
            }
        }
    }

    [TestMethod, TestCategory("Unit")]
    public void Each_KEYWARD_address_gets_its_own_credential()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("The Windows Credential Manager exists on Windows only.");
            return;
        }

        // Nothing about the installations is built in: the target comes from the address the user configures.
        Assert.AreEqual("AmKeyward:Agent:toolbox.bvd.li", Am.Keyward.Client.KeywardCredentialStore.AgentTarget(new Uri("https://toolbox.bvd.li")));
        Assert.AreEqual("AmKeyward:Agent:toolbox.ardimedia.com", Am.Keyward.Client.KeywardCredentialStore.AgentTarget(new Uri("https://Toolbox.Ardimedia.com/")));
        Assert.AreEqual("AmKeyward:Agent:keyward.example.com:8443", Am.Keyward.Client.KeywardCredentialStore.AgentTarget(new Uri("https://keyward.example.com:8443/x")));
    }

    [TestMethod, TestCategory("Unit")]
    public void Setup_confirms_a_pasted_token_without_showing_its_secret()
    {
        Assert.AreEqual("amkwa_1fc78941e51b_****", Am.Keyward.Client.KeywardTokenInput.Mask("amkwa_1fc78941e51b_7a50919007cb73e76444ed98524836613ea73ab427b769f2b0f85b2d74c2e631"));
        Assert.AreEqual("****", Am.Keyward.Client.KeywardTokenInput.Mask("amkwa_garbled"));
    }

    [TestMethod, TestCategory("Unit")]
    public void Check_reports_the_permissions_of_the_token()
    {
        var report = CheckReport.Describe(new AgentTokenInfoResponse(
            Guid.NewGuid(), "claude", ["VaultList", "ManageApplications"], 1, 2, true, "10.1.0.0/23", new DateTimeOffset(2026, 12, 29, 0, 0, 0, TimeSpan.Zero)));
        StringAssert.Contains(report, "Permissions: list entries, manage applications.");
        StringAssert.Contains(report, "Applications: 2, and may create new ones.");
        StringAssert.Contains(report, "Networks: 10.1.0.0/23.");

        var vaultOnly = CheckReport.Describe(new AgentTokenInfoResponse(
            Guid.NewGuid(), "claude", ["VaultList"], 1, 0, false, "", DateTimeOffset.UtcNow));
        Assert.DoesNotContain("Applications:", vaultOnly);
        StringAssert.Contains(vaultOnly, "Networks: any.");
    }

    [TestMethod, TestCategory("Unit")]
    public async Task Without_a_clipboard_nothing_is_requested()
    {
        var tools = new KeywardTools(new KeywardAgentClient(new HttpClient { BaseAddress = new Uri("http://unused.invalid") }), new NoSecretClipboard());
        StringAssert.Contains(await tools.RequestRevealAsync(Guid.NewGuid(), "Password", "x", default), "nothing was requested");
        StringAssert.Contains(await tools.ConsumeRevealAsync(Guid.NewGuid(), default), "not available");
    }

    internal sealed class FakeClipboard : ISecretClipboard
    {
        public string? Value { get; private set; }

        public TimeSpan? ClearAfter { get; private set; }

        /// <summary>What <see cref="Probe"/> answers: null = usable.</summary>
        public string? ProbeProblem { get; set; }

        public bool IsAvailable => true;

        public string? Probe() => ProbeProblem;

        public void CopyAndClearLater(string value, TimeSpan clearAfter)
        {
            Value = value;
            ClearAfter = clearAfter;
        }

        public void ClearPendingNow() => Value = null;
    }
}

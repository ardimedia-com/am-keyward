using Am.Keyward.Contracts;
using Am.Keyward.Ui.Blazor;
using Am.Keyward.Ui.Blazor.Software;
using Microsoft.AspNetCore.WebUtilities;

namespace Am.Keyward.Tests;

/// <summary>
/// Deep links to one application key (<c>/amkeyward/applications?app=&amp;tab=data&amp;key=&amp;env=</c>): how the
/// shared builder encodes them, how the page reads them back, what it applies for whom, the not-found cases, old links,
/// and the per-line links of the rotation notice. The page's Razor glue is thin on top of these functions.
/// </summary>
[TestClass]
public class ApplicationKeyLinkTests
{
    private static readonly Guid App = Guid.Parse("4b7d3c1e-0000-4000-8000-000000000001");
    private static readonly string[] Tabs = ["application", "envs", "data", "tokens", "monitoring", "stats"];

    [TestMethod]
    public void Key_link_encodes_colons_and_spaces_and_carries_the_data_tab()
    {
        Assert.AreEqual(
            $"/amkeyward/applications?app={App}&tab=data&key=Bexio%3AOAuth%3AClientSecret&env=Production",
            KeywardApiDefaults.ApplicationLink(App, "data", "Bexio:OAuth:ClientSecret", "Production"));
        Assert.AreEqual(
            $"/amkeyward/applications?app={App}&tab=data&key=My%20Key%3AA%26B&env=Pre%20Prod",
            KeywardApiDefaults.ApplicationLink(App, null, " My Key:A&B ", "Pre Prod"));
    }

    [TestMethod]
    public void Without_a_key_the_link_stays_as_before_and_an_environment_alone_is_dropped()
    {
        Assert.AreEqual($"/amkeyward/applications?app={App}", KeywardApiDefaults.ApplicationLink(App));
        Assert.AreEqual($"/amkeyward/applications?app={App}&tab=tokens", KeywardApiDefaults.ApplicationLink(App, "tokens"));
        Assert.AreEqual($"/amkeyward/applications?app={App}&tab=data", KeywardApiDefaults.ApplicationLink(App, "data", null, "Production"));
        Assert.AreEqual($"/amkeyward/applications?app={App}&tab=data", KeywardApiDefaults.ApplicationLink(App, "data", "  ", "Production"));
    }

    [TestMethod]
    [DataRow("Bexio:ApiToken", "Production")]
    [DataRow("ConnectionStrings:Main", null)]
    [DataRow("Key with spaces:and/slash", "Pre Prod")]
    [DataRow("Ümlaut:Schlüssel", "Entwicklung")]
    public void A_built_link_reads_back_to_the_same_target(string key, string? environment)
    {
        var target = ApplicationLinkTarget.From(App, null, key, environment);
        var query = QueryHelpers.ParseQuery(new Uri("https://keyward.example" + target.ToRelativeUrl()).Query);

        // What Blazor's [SupplyParameterFromQuery] hands the page: the decoded values.
        var parsed = ApplicationLinkTarget.From(
            Guid.Parse(query["app"]!), query["tab"], query["key"], query.TryGetValue("env", out var env) ? env.ToString() : null);

        Assert.AreEqual(target, parsed);
        Assert.AreEqual(key, parsed.Key);
        Assert.AreEqual(environment, parsed.Environment);
        Assert.AreEqual("data", parsed.Tab);
    }

    [TestMethod]
    public void A_key_implies_the_data_tab_and_blanks_are_nothing()
    {
        Assert.AreEqual(new ApplicationLinkTarget(App, "data", "K", null), ApplicationLinkTarget.From(App, null, "K", null));
        Assert.AreEqual(new ApplicationLinkTarget(App, "data", "K", null), ApplicationLinkTarget.From(App, "tokens", "K", ""));
        Assert.AreEqual(new ApplicationLinkTarget(App, "tokens", null, null), ApplicationLinkTarget.From(App, "Tokens", " ", "Production"));
        Assert.AreEqual(new ApplicationLinkTarget(null, null, null, null), ApplicationLinkTarget.From(null, "", null, null));
    }

    [TestMethod]
    public void Old_links_still_open_the_application_and_the_tab()
    {
        var link = ApplicationLinkTarget.From(App, "tokens", null, null).Within([App], canManage: true, Tabs);
        Assert.AreEqual(new ApplicationLinkTarget(App, "tokens", null, null), link);

        var appOnly = ApplicationLinkTarget.From(App, null, null, null).Within([App], canManage: true, Tabs);
        Assert.AreEqual(new ApplicationLinkTarget(App, null, null, null), appOnly);

        // An unknown tab is ignored, the application still opens.
        var unknownTab = ApplicationLinkTarget.From(App, "nonsense", null, null).Within([App], canManage: true, Tabs);
        Assert.AreEqual(new ApplicationLinkTarget(App, null, null, null), unknownTab);
    }

    [TestMethod]
    public void Without_access_a_link_applies_nothing_and_a_reader_gets_only_the_application()
    {
        var link = ApplicationLinkTarget.From(App, "data", "Bexio:ApiToken", "Production");

        // Not among the reachable applications: nothing is applied — the same as a link to an application that does not exist.
        Assert.IsNull(link.Within([Guid.NewGuid()], canManage: true, Tabs));
        Assert.IsNull(link.Within([], canManage: false, Tabs));

        // A read-only member: the application (its environments), never the data tab or a key.
        Assert.AreEqual(new ApplicationLinkTarget(App, null, null, null), link.Within([App], canManage: false, Tabs));

        // A manager: everything the link asks for.
        Assert.AreEqual(new ApplicationLinkTarget(App, "data", "Bexio:ApiToken", "Production"), link.Within([App], canManage: true, Tabs));
    }

    [TestMethod]
    public void Unknown_key_or_environment_resolves_to_null_for_a_notice_instead_of_throwing()
    {
        string[] keys = ["Bexio:ApiToken", "Bexio:OAuth:ClientId"];
        Assert.AreEqual("Bexio:ApiToken", ApplicationLinkTarget.Match(keys, "bexio:apitoken"));
        Assert.IsNull(ApplicationLinkTarget.Match(keys, "Bexio:Gone"));
        Assert.IsNull(ApplicationLinkTarget.Match(keys, null));
        Assert.IsNull(ApplicationLinkTarget.Match([], "Bexio:ApiToken"));

        string[] environments = ["Development", "Production"];
        Assert.AreEqual("Production", ApplicationLinkTarget.Match(environments, "production"));
        Assert.IsNull(ApplicationLinkTarget.Match(environments, "Staging"));
    }

    [TestMethod]
    public void The_agent_api_key_link_matches_the_shared_builder()
    {
        Assert.AreEqual(
            KeywardApiDefaults.ApplicationLink(App, "data", "Bexio:ApiToken", "Production"),
            Am.Keyward.Api.KeywardAgentApplicationsApi.KeyLink(App, "Bexio:ApiToken", "Production"));
        Assert.AreEqual(
            $"/amkeyward/applications?app={App}&tab=data&key=Bexio%3AApiToken",
            Am.Keyward.Api.KeywardAgentApplicationsApi.KeyLink(App, "Bexio:ApiToken"));
    }

    [TestMethod]
    public void A_notice_paragraph_with_a_link_renders_as_a_link_in_html_and_text()
    {
        var url = "https://keyward.example" + KeywardApiDefaults.ApplicationLink(App, "data", "Bexio:ApiToken", "Production");
        var content = new BrandedEmailContent
        {
            Title = "Rotation due",
            Paragraphs = ["Intro", "Bexio:ApiToken <Production> in 10 days", "Outro"],
            ParagraphLinks = [null, url],
        };

        var html = BrandedEmail.RenderHtml(content);
        StringAssert.Contains(html, $"<a href=\"{System.Net.WebUtility.HtmlEncode(url)}\"");
        StringAssert.Contains(html, "Bexio:ApiToken &lt;Production&gt; in 10 days</a>");
        Assert.IsFalse(html.Contains(">Intro</a>", StringComparison.Ordinal));

        var text = BrandedEmail.RenderText(content);
        StringAssert.Contains(text, $"Bexio:ApiToken <Production> in 10 days\r\n{url}\r\n\r\n");
        StringAssert.Contains(text, "Outro\r\n\r\n");
    }
}

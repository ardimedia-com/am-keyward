using System.Text.RegularExpressions;
using System.Xml.Linq;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain;
using Am.Keyward.Core.Domain.Agent;

namespace Am.Keyward.Tests;

/// <summary>
/// The UI texts of the features built from 14.12.2026 on (audit view, version history, emergency copy) exist in all six
/// languages, with the same placeholders. Older areas are not checked here: es/fr/it/pt partly fall back to English.
/// </summary>
[TestClass]
public partial class ResourceParityTests
{
    private static readonly string[] FeaturePrefixes =
        ["Audit.", "Page.Audit.", "Nav.Audit", "Vault.AuditTrail", "History.", "EmergencyCopy.", "Page.EmergencyCopy.", "Nav.EmergencyCopy", "Email.EmergencyCopy.", "Start.", "Search.", "Head.", "Common.Back", "Common.Add", "App.New.Title", "Vault.Field.Vault", "Vault.Group.", "Vault.New.", "AgentTokens.Reveal."];

    private static readonly string[] Cultures = ["de", "fr", "it", "es", "pt"];

    [TestMethod]
    public void Feature_texts_exist_in_all_six_languages_with_the_same_placeholders()
    {
        var neutral = Load(null);
        var keys = neutral.Keys.Where(k => FeaturePrefixes.Any(p => k.StartsWith(p, StringComparison.Ordinal))).ToList();
        Assert.IsTrue(keys.Count > 50, "the feature keys were not found in SharedResource.resx");

        var problems = new List<string>();
        foreach (var culture in Cultures)
        {
            var texts = Load(culture);
            foreach (var key in keys)
            {
                if (!texts.TryGetValue(key, out var text) || string.IsNullOrWhiteSpace(text))
                {
                    problems.Add($"{culture}: {key} missing");
                }
                else if (!Placeholders(text).SetEquals(Placeholders(neutral[key])))
                {
                    problems.Add($"{culture}: {key} placeholders differ");
                }
            }
        }

        Assert.IsEmpty(problems, string.Join(Environment.NewLine, problems));
    }

    [TestMethod]
    public void Every_audit_action_actor_kind_and_area_has_a_label()
    {
        var neutral = Load(null);
        var expected = Enum.GetNames<AuditAction>().Select(n => $"Audit.Action.{n}")
            .Concat(Enum.GetNames<ActorKind>().Select(n => $"Audit.ActorKind.{n}"))
            .Concat(Enum.GetNames<AuditResourceCategory>().Select(n => $"Audit.Category.{n}"))
            .Concat(AuditedField.All.Select(f => $"Audit.Field.{f}"))
            .Concat(Enum.GetNames<RevealRequestStatus>().Where(n => n != nameof(RevealRequestStatus.Pending)).Select(n => $"AgentTokens.Reveal.Result.{n}"));

        var missing = expected.Where(k => !neutral.ContainsKey(k)).ToList();

        Assert.IsEmpty(missing, string.Join(", ", missing));
    }

    private static HashSet<string> Placeholders(string text) =>
        [.. PlaceholderPattern().Matches(text).Select(m => m.Value)];

    private static Dictionary<string, string> Load(string? culture)
    {
        var file = Path.Combine(ResourcesDirectory(), culture is null ? "SharedResource.resx" : $"SharedResource.{culture}.resx");
        return XDocument.Load(file).Root!.Elements("data")
            .ToDictionary(d => (string)d.Attribute("name")!, d => (string?)d.Element("value") ?? "");
    }

    private static string ResourcesDirectory()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "src", "Am.Keyward.Ui.Blazor", "Resources");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new DirectoryNotFoundException("src/Am.Keyward.Ui.Blazor/Resources not found above the test output.");
    }

    [GeneratedRegex(@"\{\d+(:[^}]*)?\}")]
    private static partial Regex PlaceholderPattern();
}

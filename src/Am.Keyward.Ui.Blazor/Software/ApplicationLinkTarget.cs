using Am.Keyward.Contracts;

namespace Am.Keyward.Ui.Blazor.Software;

/// <summary>
/// What a link to the applications page asks for: an application, a tab, one key and one of its environments
/// (<c>?app=&amp;tab=&amp;key=&amp;env=</c>, see <see cref="KeywardApiDefaults.ApplicationsPath"/>). Normalized, so the
/// page can compare the link it applied last with the one in the address bar: blanks are null, a key implies the
/// «Daten» tab, an environment without a key means nothing.
/// <para>
/// A link is a wish, never a credential: the page applies it only within what the signed-in person may see, and
/// opening a key never reveals a value.
/// </para>
/// </summary>
internal sealed record ApplicationLinkTarget(Guid? ApplicationId, string? Tab, string? Key, string? Environment)
{
    /// <summary>The tab a key lives on.</summary>
    public const string DataTab = "data";

    /// <summary>Normalizes the raw query values (as Blazor supplies them, already URL-decoded).</summary>
    public static ApplicationLinkTarget From(Guid? applicationId, string? tab, string? key, string? environment)
    {
        var normalizedKey = Blank(key);
        return new ApplicationLinkTarget(
            applicationId,
            normalizedKey is not null ? DataTab : Blank(tab)?.ToLowerInvariant(),
            normalizedKey,
            normalizedKey is null ? null : Blank(environment));
    }

    /// <summary>
    /// What of this link the page may apply for the signed-in person: nothing when the application is not among the
    /// ones they reach (the page then behaves as if the link named none — it does not tell whether it exists); for a
    /// read-only person only the application (they see its environments, no tabs); for a manager the application, a
    /// known tab and the key. A key keeps the «Daten» tab even next to an unknown tab.
    /// </summary>
    public ApplicationLinkTarget? Within(IEnumerable<Guid> reachableApplications, bool canManage, IEnumerable<string> tabs)
    {
        if (ApplicationId is not { } id || !reachableApplications.Contains(id))
        {
            return null;
        }

        if (!canManage)
        {
            return new ApplicationLinkTarget(id, null, null, null);
        }

        var tab = Key is not null ? DataTab : tabs.Contains(Tab) ? Tab : null;
        return this with { Tab = tab };
    }

    /// <summary>
    /// The name from <paramref name="available"/> that <paramref name="requested"/> means — keys and environments are
    /// matched case-insensitively, like everywhere in Keyward. Null when there is none (the page shows a notice).
    /// </summary>
    public static string? Match(IEnumerable<string> available, string? requested) =>
        requested is null ? null : available.FirstOrDefault(a => string.Equals(a, requested, StringComparison.OrdinalIgnoreCase));

    /// <summary>The page path with this target's query (same builder as the agent API and the notices).</summary>
    public string ToRelativeUrl() => ApplicationId is { } id
        ? KeywardApiDefaults.ApplicationLink(id, Tab, Key, Environment)
        : KeywardApiDefaults.ApplicationsPath;

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

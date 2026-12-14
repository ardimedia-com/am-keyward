using System.Text.RegularExpressions;
using Microsoft.Extensions.Localization;

namespace Am.Keyward.Ui.Blazor.Pages;

/// <summary>
/// The emergency copy's audit reasons are stored in English («Download: 12 entries, 3 values», «Nightly: … → file»,
/// «Nightly passphrase set/removed»); this shows them in the UI language — on the emergency copy page and in the audit
/// view alike. Anything else returns null.
/// </summary>
internal static partial class EmergencyCopyDetail
{
    [GeneratedRegex(@"^(?<kind>Download|Nightly): (?<entries>\d+) entries, (?<values>\d+) values(?: → (?<file>.+))?$")]
    private static partial Regex CopyPattern();

    public static string? Describe(string? reason, IStringLocalizer loc)
    {
        if (reason is null)
        {
            return null;
        }

        if (CopyPattern().Match(reason) is { Success: true } m)
        {
            var text = loc["EmergencyCopy.Detail.Contents", m.Groups["entries"].Value, m.Groups["values"].Value].Value;
            return m.Groups["file"].Success ? $"{text} → {m.Groups["file"].Value}" : text;
        }

        return reason switch
        {
            "Nightly passphrase set" => loc["EmergencyCopy.Detail.PassphraseSet"].Value,
            "Nightly passphrase removed" => loc["EmergencyCopy.Detail.PassphraseRemoved"].Value,
            _ => null,
        };
    }

    /// <summary>Whether the audit reason is a manual download (as opposed to a nightly file).</summary>
    public static bool IsDownload(string? reason) => reason?.StartsWith("Download:", StringComparison.Ordinal) == true;
}

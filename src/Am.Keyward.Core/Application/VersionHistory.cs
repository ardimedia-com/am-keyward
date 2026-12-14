using Am.Keyward.Core.Domain;

namespace Am.Keyward.Core.Application;

/// <summary>
/// The fields a version history names as changed (T2351): never a value, only which part of the entry changed.
/// A Login names its parts; any other entry type has one <see cref="Value"/>.
/// </summary>
public static class VersionField
{
    public const string Url = "Url";
    public const string Username = "Username";
    public const string Password = "Password";
    public const string Note = "Note";
    public const string Totp = "Totp";
    public const string Value = "Value";
}

/// <summary>One version in a history list. Carries no value.</summary>
/// <param name="VersionNumber">The version's number (1 = first).</param>
/// <param name="CreatedAt">When it was stored.</param>
/// <param name="CreatedByName">Who stored it (display name); null for the system, an application token or a version
/// stored before the column existed.</param>
/// <param name="IsCurrent">Whether it is the current version.</param>
/// <param name="ChangedFields">What changed against the version before it (<see cref="VersionField"/>); empty when the
/// content is the same (a rename or move stored a new version); null when the version before it is not kept.</param>
public sealed record VersionHistoryEntry(
    int VersionNumber,
    DateTimeOffset CreatedAt,
    string? CreatedByName,
    bool IsCurrent,
    IReadOnlyList<string>? ChangedFields);

/// <summary>An earlier version of a vault entry, decrypted for viewing (the view is audited).</summary>
public sealed record VaultItemVersionContent(Guid ItemId, ItemType Type, int VersionNumber, DateTimeOffset CreatedAt, string Content);

/// <summary>An earlier version of an application value, decrypted for viewing (the view is audited).</summary>
public sealed record SecretVersionContent(string Key, string Environment, int VersionNumber, DateTimeOffset CreatedAt, string Value);

/// <summary>Raised when a version number does not exist (any more) for the entry or value.</summary>
public sealed class VersionNotFoundException(int versionNumber)
    : InvalidOperationException($"Version {versionNumber} does not exist (any more).")
{
    public int VersionNumber { get; } = versionNumber;
}

/// <summary>Compares two versions' contents field by field — the only place a history looks at values.</summary>
public static class VersionDiff
{
    /// <summary>The fields that differ between <paramref name="previous"/> and <paramref name="current"/>.</summary>
    public static IReadOnlyList<string> ChangedFields(ItemType type, string previous, string current)
    {
        if (type != ItemType.Login)
        {
            return string.Equals(previous, current, StringComparison.Ordinal) ? [] : [VersionField.Value];
        }

        var a = LoginContent.Parse(previous);
        var b = LoginContent.Parse(current);
        var changed = new List<string>();
        if (!string.Equals(a.Url, b.Url, StringComparison.Ordinal)) changed.Add(VersionField.Url);
        if (!string.Equals(a.Username, b.Username, StringComparison.Ordinal)) changed.Add(VersionField.Username);
        if (!string.Equals(a.Password, b.Password, StringComparison.Ordinal)) changed.Add(VersionField.Password);
        if (!string.Equals(a.Totp, b.Totp, StringComparison.Ordinal)) changed.Add(VersionField.Totp);
        if (!string.Equals(a.Note, b.Note, StringComparison.Ordinal)) changed.Add(VersionField.Note);
        return changed;
    }
}

namespace Am.Keyward.Infrastructure.Kdbx;

/// <summary>One entry of a KeePass database, as Keyward writes it: the five standard fields plus the 2FA link.</summary>
/// <param name="Title">The entry name.</param>
/// <param name="UserName">The user name (empty when none).</param>
/// <param name="Password">The secret (password, value, connection string …).</param>
/// <param name="Url">The address (empty when none).</param>
/// <param name="Notes">Free text.</param>
/// <param name="Otp">The 2FA key as an <c>otpauth://</c> link (KeePassXC's «otp» field); null when none.</param>
/// <param name="Tags">KeePass tags, e.g. the entry type or the environment; null when none.</param>
/// <param name="Modified">When the content last changed; the export time when unknown.</param>
internal sealed record KdbxEntry(
    string Title,
    string UserName,
    string Password,
    string Url,
    string Notes,
    string? Otp = null,
    string? Tags = null,
    DateTimeOffset? Modified = null);

/// <summary>A group (folder) with its entries and sub-groups.</summary>
internal sealed class KdbxGroup(string name)
{
    public string Name { get; } = name;

    public List<KdbxEntry> Entries { get; } = [];

    public List<KdbxGroup> Groups { get; } = [];

    /// <summary>The sub-group with <paramref name="childName"/>, created on first use.</summary>
    public KdbxGroup Child(string childName)
    {
        var child = Groups.FirstOrDefault(g => string.Equals(g.Name, childName, StringComparison.Ordinal));
        if (child is null)
        {
            child = new KdbxGroup(childName);
            Groups.Add(child);
        }

        return child;
    }

    /// <summary>All entries of this group and every sub-group.</summary>
    public IEnumerable<KdbxEntry> AllEntries() => Entries.Concat(Groups.SelectMany(g => g.AllEntries()));
}

/// <summary>A whole KeePass database: its name, description and root group.</summary>
internal sealed record KdbxDocument(string DatabaseName, string Description, KdbxGroup Root);

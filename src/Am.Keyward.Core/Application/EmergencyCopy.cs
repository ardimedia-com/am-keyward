using System.Security.Cryptography;

namespace Am.Keyward.Core.Application;

/// <summary>Rules for the emergency copy's passphrase (decision T2352 A+: at least 20 characters, kept on paper).</summary>
public static class EmergencyCopyPolicy
{
    public const int MinPassphraseLength = 20;

    // No 0/O, 1/l/I: the passphrase is copied from paper by hand.
    private const string Alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    /// <summary>Throws <see cref="ArgumentException"/> for a passphrase shorter than <see cref="MinPassphraseLength"/>
    /// characters (surrounding spaces do not count).</summary>
    public static void EnsureStrong(string? passphrase)
    {
        if (passphrase is null || passphrase.Trim().Length < MinPassphraseLength)
        {
            throw new ArgumentException(
                $"The emergency copy passphrase needs at least {MinPassphraseLength} characters.", nameof(passphrase));
        }
    }

    /// <summary>A fresh passphrase for paper: six groups of five characters (about 175 bits), e.g. «hW7kq-…».</summary>
    public static string Generate()
    {
        var groups = new string[6];
        for (var g = 0; g < groups.Length; g++)
        {
            groups[g] = new string(Enumerable.Range(0, 5).Select(_ => Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)]).ToArray());
        }

        return string.Join('-', groups);
    }
}

/// <summary>A written emergency copy: a KDBX 4 file and what it holds.</summary>
public sealed record EmergencyCopyFile(string FileName, byte[] Content, int Entries, int Values);

/// <summary>One emergency copy in the audit trail (manual download or nightly file).</summary>
public sealed record EmergencyCopyRun(DateTimeOffset At, bool Nightly, string Detail);

/// <summary>The emergency copy page's view: the nightly job's configuration and the tenant's stored passphrase.</summary>
/// <param name="NightlyEnabled">Whether the host runs the nightly job (<c>Keyward:EmergencyCopy:Enabled</c>).</param>
/// <param name="Directory">Where the nightly copies go (configured on the server).</param>
/// <param name="KeepCopies">How many nightly copies per tenant are kept.</param>
/// <param name="Hour">From which hour (server time) the nightly copy is written.</param>
/// <param name="Environments">Which environments' application values go into a copy (empty = all).</param>
/// <param name="PassphraseStored">Whether this tenant stored a passphrase for the nightly copy.</param>
/// <param name="PassphraseUpdatedAt">When it was set.</param>
/// <param name="PassphraseUpdatedBy">Who set it (display name).</param>
/// <param name="RecentRuns">The latest copies from the audit trail, newest first.</param>
public sealed record EmergencyCopyStatus(
    bool NightlyEnabled,
    string? Directory,
    int KeepCopies,
    int Hour,
    IReadOnlyList<string> Environments,
    bool PassphraseStored,
    DateTimeOffset? PassphraseUpdatedAt,
    string? PassphraseUpdatedBy,
    IReadOnlyList<EmergencyCopyRun> RecentRuns);

/// <summary>
/// The offline emergency copy (decision T2352 A+): every team vault and the tenant's application values (by default
/// Production) as a KDBX 4 file encrypted with a passphrase of its own — not with the KEK, so it opens in KeePass /
/// KeePassXC without Keyward, its database or its key. Tenant admins (and system admins) only; every copy is audited
/// (<c>Export</c> of «EmergencyCopy») and the tenant admins get a mail. Personal vaults are never part of a copy.
/// </summary>
public interface IEmergencyCopyService
{
    Task<EmergencyCopyStatus> GetStatusAsync(Guid actorUserId, Guid tenantId, CancellationToken ct = default);

    /// <summary>Builds a copy for download, encrypted with <paramref name="passphrase"/> (at least
    /// <see cref="EmergencyCopyPolicy.MinPassphraseLength"/> characters). The file is opened again before it is
    /// returned, so a copy that does not open is never handed out.</summary>
    Task<EmergencyCopyFile> CreateAsync(Guid actorUserId, Guid tenantId, string passphrase, CancellationToken ct = default);

    /// <summary>Stores (or with null removes) the passphrase the nightly copies of this tenant are encrypted with.</summary>
    Task SetNightlyPassphraseAsync(Guid actorUserId, Guid tenantId, string? passphrase, CancellationToken ct = default);
}

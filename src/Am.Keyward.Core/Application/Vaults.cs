using System.Text.Json;
using Am.Keyward.Core.Domain;

namespace Am.Keyward.Core.Application;

/// <summary>Creates a personal (tenant-less, user-owned) vault.</summary>
public sealed record CreatePersonalVaultCommand(Guid UserId, string Name);

/// <summary>Creates a tenant-owned ("team") vault; the creator is granted Manage on it.</summary>
public sealed record CreateTenantVaultCommand(Guid UserId, Guid TenantId, string Name);

/// <summary>Shares a tenant vault with another user at a permission level (actor must have Manage).</summary>
public sealed record ShareVaultWithUserCommand(Guid ActorUserId, Guid TenantId, Guid VaultId, Guid GranteeUserId, Permission Permission);

/// <summary>A user who can be granted access to a tenant vault.</summary>
public sealed record ShareCandidate(Guid UserId, string DisplayName);

/// <summary>An existing share on a vault (a user or a group, per PrincipalType).</summary>
public sealed record VaultShare(PrincipalType PrincipalType, Guid PrincipalId, string DisplayName, Permission Permission);

/// <summary>Shares a tenant vault with a group at a permission level (actor must have Manage).</summary>
public sealed record ShareVaultWithGroupCommand(Guid ActorUserId, Guid TenantId, Guid VaultId, Guid GroupId, Permission Permission);

/// <summary>Adds a folder to a vault the user owns.</summary>
public sealed record AddVaultFolderCommand(Guid UserId, Guid VaultId, string Name, Guid? ParentFolderId = null);

/// <summary>Adds a typed item to a vault, encrypting its content into a new version.</summary>
public sealed record AddVaultItemCommand(Guid UserId, Guid VaultId, Guid? FolderId, ItemType Type, string Name, string Content);

/// <summary>
/// Updates an item's name/folder and stores its new content as a new encrypted version. With
/// <paramref name="ExpectedVersionId"/> (the <see cref="VaultItemReference.VersionId"/> / <see cref="VaultItemDetail.VersionId"/>
/// the editor started from) the change is applied only if nobody changed the item in between — otherwise
/// <see cref="VaultItemVersionConflictException"/>. Null keeps last-writer-wins (callers should always pass it).
/// </summary>
public sealed record UpdateVaultItemCommand(Guid UserId, Guid ItemId, string Name, Guid? FolderId, string Content, Guid? ExpectedVersionId = null);

/// <summary>A vault as a list shows it. <paramref name="CanManage"/>: the user the list is for may rename, share and delete
/// it; <paramref name="CanWrite"/>: they may add, change, move and delete its entries and folders (both always true for a
/// personal vault, which is its owner's).</summary>
public sealed record VaultSummary(Guid Id, string Name, ProtectionMode ProtectionMode, DateTimeOffset CreatedAt, bool AgentAccessAllowed = false, bool CanManage = true, bool CanWrite = true);

public sealed record VaultItemSummary(Guid Id, Guid? FolderId, ItemType Type, string Name, DateTimeOffset CreatedAt);

/// <summary>An item plus its decrypted content (for viewing/editing). <paramref name="PublicId"/> is the
/// stable, shareable id used to build a deep link to this item (survives cross-vault moves).
/// <paramref name="VersionId"/> is the item's revision, to pass back as
/// <see cref="UpdateVaultItemCommand.ExpectedVersionId"/>.</summary>
public sealed record VaultItemDetail(Guid Id, Guid VaultId, Guid? FolderId, ItemType Type, string Name, string Content, Guid PublicId, Guid VersionId = default);

/// <summary>Where a deep link (public item id) resolves to: the item, its vault, and whether that vault is a
/// tenant ("team") vault — enough to route to the right page without decrypting the item.</summary>
public sealed record VaultItemLink(Guid ItemId, Guid VaultId, bool IsTeamVault);

public sealed record VaultFolderSummary(Guid Id, string Name, DateTimeOffset CreatedAt, Guid? ParentFolderId = null);

/// <summary>A login parsed from an import file (e.g. a Microsoft Edge / Chrome password export).</summary>
public sealed record ImportedLogin(string Name, string Url, string Username, string Password, string Note, string Totp = "");

/// <summary>
/// The structured content of a Login item: url / username / password / note and the optional 2FA key (<see cref="Fields.Totp"/>,
/// an <c>otpauth://totp/…</c> link — decision T15 A), stored as JSON inside the
/// item's encrypted value (the item's Name is the cleartext title). Other item types store their content
/// as-is. Keeping this in one place lets the UI and the importer compose/parse it identically.
/// </summary>
public static class LoginContent
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <param name="Totp">The 2FA key as a normalised <c>otpauth://totp/…</c> link, or empty. Absent in entries stored
    /// before 0.27 — they read as empty.</param>
    public sealed record Fields(string Url, string Username, string Password, string Note, string Totp = "");

    /// <summary>The JSON stored for a Login. A 2FA key (secret or otpauth link) is validated and normalised here, so
    /// every writer — UI, import, agent — stores the same form; an invalid one throws <see cref="ArgumentException"/>.</summary>
    public static string ToJson(string url, string username, string password, string note, string totp = "") =>
        JsonSerializer.Serialize(
            new Fields(url ?? "", username ?? "", password ?? "", note ?? "", string.IsNullOrWhiteSpace(totp) ? "" : Totp.Normalize(totp)),
            Json);

    /// <summary>Rejects Login content whose 2FA key cannot be read (for callers that pass ready-made JSON).</summary>
    public static void EnsureValid(string? content)
    {
        var fields = Parse(content);
        if (fields.Totp.Length > 0)
        {
            Totp.Parse(fields.Totp);
        }
    }

    public static Fields Parse(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return new Fields("", "", "", "");
        }

        try
        {
            var fields = JsonSerializer.Deserialize<Fields>(content, Json) ?? new Fields("", "", "", "");
            return fields with { Totp = fields.Totp ?? "" };
        }
        catch (JsonException)
        {
            // Not structured JSON (e.g. a plain note migrated in) — treat the whole thing as the note.
            return new Fields("", "", "", content);
        }
    }
}

/// <summary>
/// Application service for human vaults: personal (user-owned) and tenant ("team", grant-shared) vaults,
/// each server-side encrypted. Full CRUD on vaults, folders and items. Access is server-authoritative on
/// the current user; tenant vaults additionally require an access grant (read/write/manage).
/// </summary>
public interface IVaultService
{
    // Vaults
    Task<Guid> CreatePersonalVaultAsync(CreatePersonalVaultCommand command, CancellationToken ct = default);
    Task<Guid> CreateTenantVaultAsync(CreateTenantVaultCommand command, CancellationToken ct = default);
    Task<IReadOnlyList<VaultSummary>> ListVaultsAsync(Guid userId, CancellationToken ct = default);

    /// <summary>
    /// Opens or closes a vault to AI agent tokens (<see cref="Domain.Human.Vault.AgentAccessAllowed"/>): a team vault
    /// with Manage on it, a personal vault by its owner.
    /// Requires Manage on the vault; a personal vault can never be opened.
    /// </summary>
    Task SetAgentAccessAsync(Guid userId, Guid vaultId, bool allowed, CancellationToken ct = default);

    /// <summary>Tenant ("team") vaults the user has been granted access to (includes ones they created).</summary>
    Task<IReadOnlyList<VaultSummary>> ListSharedVaultsAsync(Guid userId, Guid tenantId, CancellationToken ct = default);

    Task RenameVaultAsync(Guid userId, Guid vaultId, string name, CancellationToken ct = default);
    Task DeleteVaultAsync(Guid userId, Guid vaultId, CancellationToken ct = default);

    // Sharing (tenant vaults)
    Task ShareWithUserAsync(ShareVaultWithUserCommand command, CancellationToken ct = default);
    Task ShareWithGroupAsync(ShareVaultWithGroupCommand command, CancellationToken ct = default);

    /// <summary>Removes a user's or group's grant on a vault (actor must have Manage).</summary>
    Task RevokeShareAsync(Guid actorUserId, Guid tenantId, Guid vaultId, PrincipalType principalType, Guid principalId, CancellationToken ct = default);

    /// <summary>Users in the tenant the actor can share a vault with (excludes the actor).</summary>
    Task<IReadOnlyList<ShareCandidate>> ListShareCandidatesAsync(Guid actorUserId, Guid tenantId, CancellationToken ct = default);

    Task<IReadOnlyList<VaultShare>> ListVaultSharesAsync(Guid actorUserId, Guid vaultId, CancellationToken ct = default);

    // Folders
    Task<Guid> AddFolderAsync(AddVaultFolderCommand command, CancellationToken ct = default);
    Task RenameFolderAsync(Guid userId, Guid vaultId, Guid folderId, string name, CancellationToken ct = default);
    Task DeleteFolderAsync(Guid userId, Guid vaultId, Guid folderId, CancellationToken ct = default);
    Task<IReadOnlyList<VaultFolderSummary>> ListFoldersAsync(Guid userId, Guid vaultId, CancellationToken ct = default);

    // Items
    Task<Guid> AddItemAsync(AddVaultItemCommand command, CancellationToken ct = default);
    Task UpdateItemAsync(UpdateVaultItemCommand command, CancellationToken ct = default);
    Task DeleteItemAsync(Guid userId, Guid itemId, CancellationToken ct = default);
    Task<IReadOnlyList<VaultItemSummary>> ListItemsAsync(Guid userId, Guid vaultId, CancellationToken ct = default);

    /// <summary>An item with its decrypted content (for view/edit). Null if not found / not accessible.</summary>
    Task<VaultItemDetail?> GetItemAsync(Guid userId, Guid itemId, CancellationToken ct = default);

    /// <summary>
    /// Resolves a shareable public item id (deep link) to its location — item id, vault, and whether the vault
    /// is a "team" vault — so the caller can route to the right page. Routing only: does NOT decrypt content
    /// or record a read (the actual open goes through <see cref="GetItemAsync"/>). Null if the id matches no
    /// item the user may read.
    /// </summary>
    Task<VaultItemLink?> ResolveItemLinkAsync(Guid userId, Guid publicId, CancellationToken ct = default);

    /// <summary>Like <see cref="GetItemAsync"/> but keyed by the shareable public id. Null if not found /
    /// not accessible.</summary>
    Task<VaultItemDetail?> GetItemByPublicIdAsync(Guid userId, Guid publicId, CancellationToken ct = default);

    /// <summary>
    /// Moves an item into another folder and/or another vault (the user needs Write on both sides). Within
    /// a vault this is a folder change; across vaults the content is decrypted and re-encrypted under the
    /// target vault's binding (the ciphertext is cryptographically bound to its vault), so the item gets a
    /// new id there. Returns the item's id after the move.
    /// </summary>
    Task<Guid> MoveItemAsync(Guid userId, Guid itemId, Guid targetVaultId, Guid? targetFolderId, CancellationToken ct = default);

    /// <summary>Moves several items at once (same rules as <see cref="MoveItemAsync"/>), atomically.</summary>
    Task MoveItemsAsync(Guid userId, IReadOnlyList<Guid> itemIds, Guid targetVaultId, Guid? targetFolderId, CancellationToken ct = default);

    /// <summary>
    /// Moves a folder under another parent (null = vault root) — within its vault a plain reparent (a
    /// folder can never be moved into itself or one of its descendants); into ANOTHER vault the whole
    /// subtree moves: folders are recreated there and every contained item is re-encrypted under the
    /// target vault's binding, atomically. Returns the folder's id after the move.
    /// </summary>
    Task<Guid> MoveFolderAsync(Guid userId, Guid folderId, Guid targetVaultId, Guid? targetParentFolderId, CancellationToken ct = default);

    Task<string?> ReadItemAsync(Guid userId, Guid itemId, CancellationToken ct = default);

    /// <summary>Bulk-imports logins (e.g. from a browser password export) into a vault; returns the count.</summary>
    Task<int> ImportLoginsAsync(Guid userId, Guid vaultId, IReadOnlyList<ImportedLogin> logins, CancellationToken ct = default);

    /// <summary>
    /// Exports the vault's LOGIN items decrypted (for an Edge/Chrome-compatible CSV via
    /// <see cref="EdgePasswordCsv.Write"/>). A bulk plaintext disclosure, so: personal vaults only for
    /// their owner; TEAM vaults only for tenant admins (or system admins) — a Manage grant is not enough.
    /// Audited as one export event.
    /// </summary>
    Task<IReadOnlyList<ImportedLogin>> ExportVaultLoginsAsync(Guid userId, Guid vaultId, CancellationToken ct = default);

    /// <summary>
    /// Searches ALL vaults the user can read (personal, or the tenant's shared vaults when
    /// <paramref name="teamVaults"/> is true) for items matching <paramref name="query"/> in any field —
    /// name, and the decrypted content (login URL / username / note, or the value of other item types).
    /// Login passwords are deliberately NOT matched. Queries shorter than 2 characters return nothing.
    /// </summary>
    Task<IReadOnlyList<VaultItemSearchHit>> SearchItemsAsync(Guid userId, Guid tenantId, string query, CancellationToken ct = default);

    /// <summary>
    /// Items of the given vaults whose cleartext name contains <paramref name="query"/> (at least 2 characters,
    /// case-insensitive). Never decrypts. Writes no audit entry for a person (names are not secret, and the UI
    /// searches as you type); an AI agent's search IS audited (<c>VaultSearch</c>), so enumeration leaves a trail. At most
    /// <paramref name="limit"/> hits. The caller decides which vaults may be searched; each is still checked
    /// for the user's Read grant.
    /// </summary>
    Task<IReadOnlyList<VaultItemSearchHit>> SearchItemNamesAsync(Guid userId, IReadOnlyCollection<Guid> vaultIds, string query, int limit = 100, CancellationToken ct = default);

    /// <summary>
    /// An item's non-secret fields (<see cref="VaultItemMetadata"/>). For a Login the value is decrypted to read
    /// url and username, and that read is audited (<c>VaultItemMetadata</c>); other types are not decrypted.
    /// Null when the item does not exist or has no value yet.
    /// </summary>
    Task<VaultItemMetadata?> GetItemMetadataAsync(Guid userId, Guid itemId, CancellationToken ct = default);

    /// <summary>An item's id, public id and current version — no decryption, no audit entry. Null if not found.</summary>
    Task<VaultItemReference?> GetItemReferenceAsync(Guid userId, Guid itemId, CancellationToken ct = default);

    /// <summary>
    /// Applies a partial change (see <see cref="PatchVaultItemCommand"/>) and writes a new version when the content
    /// changes. Decrypts the current value internally without a Read audit entry — the caller never sees it — and
    /// audits the Update. Throws <see cref="VaultItemVersionConflictException"/> when the item is no longer at the
    /// expected version, also when a concurrent change wins the race; <see cref="ArgumentException"/> when a field
    /// does not fit the item type or nothing would change.
    /// </summary>
    Task<VaultItemReference> PatchItemAsync(PatchVaultItemCommand cmd, CancellationToken ct = default);

    /// <summary>
    /// Decrypts and returns ONE secret field of an item — a Login password or note, or another type value — and
    /// audits it as <c>Reveal</c> with <paramref name="reason"/>. The only caller is the approved reveal flow; the
    /// UI opens items through <see cref="GetItemAsync"/>. Null when the item has no value.
    /// </summary>
    Task<string?> RevealFieldAsync(Guid userId, Guid itemId, Domain.Agent.RevealField field, string reason, CancellationToken ct = default);

    /// <summary>
    /// The current one-time code of a Login with a 2FA key, audited as <c>Reveal</c> with <paramref name="reason"/>.
    /// For AI agent tokens holding the permission «one-time codes» (decision T16 B). Null when the item has no value;
    /// <see cref="ArgumentException"/> when it is no Login or has no 2FA key.
    /// </summary>
    Task<TotpCode?> GenerateTotpCodeAsync(Guid userId, Guid itemId, string reason, CancellationToken ct = default);

    /// <summary>
    /// Records that the person showed (<see cref="AuditAction.Show"/>) or copied (<see cref="AuditAction.Copy"/>) one field
    /// of an item in the browser — decision T2350 A+: opening an entry is one Read, every reveal and copy is an entry of
    /// its own. <paramref name="field"/> is one of <see cref="AuditedField.All"/>. Needs Read on the item's vault; decrypts
    /// nothing.
    /// </summary>
    Task RecordFieldAccessAsync(Guid userId, Guid itemId, AuditAction action, string field, CancellationToken ct = default);

    /// <summary>
    /// The entry's kept versions, newest first, with who stored each and which fields changed — never a value
    /// (decision T2351 A+). Needs Read on the item's vault. Not for AI agent tokens.
    /// </summary>
    Task<IReadOnlyList<VersionHistoryEntry>> GetItemHistoryAsync(Guid userId, Guid itemId, CancellationToken ct = default);

    /// <summary>
    /// One earlier version, decrypted for viewing; audited as Read of «VaultItemVersion» with «v{number}». Needs Read
    /// on the item's vault. Not for AI agent tokens. Throws <see cref="VersionNotFoundException"/> for a pruned number.
    /// </summary>
    Task<VaultItemVersionContent> GetItemVersionAsync(Guid userId, Guid itemId, int versionNumber, CancellationToken ct = default);

    /// <summary>
    /// Restores an earlier version as a NEW current version (the history stays complete); audited as Update with
    /// «Restored v{number}». Needs Write. <paramref name="expectedRevision"/> guards against a change made meanwhile
    /// (<see cref="VaultItemVersionConflictException"/>). Not for AI agent tokens.
    /// </summary>
    Task RestoreItemVersionAsync(Guid userId, Guid itemId, int versionNumber, Guid? expectedRevision, CancellationToken ct = default);
}

/// <summary>A search match across vaults; MatchedField names the field that matched ("Name", "Url",
/// "Username", "Note" or "Value") so the UI can show where the hit was found.</summary>
public sealed record VaultItemSearchHit(Guid VaultId, string VaultName, Guid ItemId, Guid? FolderId, ItemType Type, string Name, string MatchedField);

/// <summary>
/// An item without its secret: what an agent may read with the read scope. <see cref="Url"/> and
/// <see cref="Username"/> are set for a Login only; password, note and every other type's value are never part
/// of it. <see cref="VersionId"/> identifies the current value (for optimistic concurrency on updates).
/// </summary>
/// <summary>
/// A partial change to one item, applied only if the item is still at <see cref="ExpectedVersionId"/>. Null means
/// unchanged. <see cref="Url"/>/<see cref="Username"/>/<see cref="Password"/>/<see cref="Note"/> apply to a Login
/// only (the rest of its content is kept); <see cref="Value"/> replaces the whole content of any other type.
/// </summary>
public sealed record PatchVaultItemCommand(
    Guid UserId,
    Guid ItemId,
    Guid ExpectedVersionId,
    string? Name = null,
    string? Url = null,
    string? Username = null,
    string? Password = null,
    string? Note = null,
    string? Value = null,
    string? Totp = null);

/// <summary>
/// Identifies an item and its current state without carrying any of it. <see cref="VersionId"/> is the item's
/// REVISION (<see cref="Domain.Human.VaultItem.Revision"/>): it changes with every change — a new value, a rename, a
/// folder move — so it is the right value for optimistic concurrency (the agent API's ETag).
/// </summary>
public sealed record VaultItemReference(Guid Id, Guid PublicId, Guid VersionId);

/// <summary>The item changed since the caller read it: its revision is no longer the expected one.</summary>
public sealed class VaultItemVersionConflictException(Guid itemId)
    : InvalidOperationException($"Item {itemId} was changed in the meantime; read it again and reapply the change.")
{
    public Guid ItemId { get; } = itemId;
}

public sealed record VaultItemMetadata(
    Guid Id, Guid VaultId, Guid? FolderId, ItemType Type, string Name, Guid PublicId, Guid VersionId, string? Url, string? Username,
    bool HasTotp = false);

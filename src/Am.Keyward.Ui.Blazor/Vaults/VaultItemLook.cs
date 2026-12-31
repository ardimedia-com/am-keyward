using Am.Keyward.Core.Domain;

namespace Am.Keyward.Ui.Blazor.Vaults;

/// <summary>How an entry's type looks — the same on the vaults page, in the search results and on the start page.</summary>
internal static class VaultItemLook
{
    public static string Icon(ItemType type) => type switch
    {
        ItemType.Login => "globe",
        ItemType.SecureNote => "note",
        ItemType.ApiCredential => "key",
        ItemType.ConnectionString => "layers",
        _ => "lock",
    };
}

using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Microsoft.AspNetCore.Components.Authorization;

namespace Am.Keyward.Ui.Blazor;

/// <summary>What «+ New» can create.</summary>
internal enum KeywardNewItem
{
    Entry,
    Vault,
    Application,
    AgentToken,
}

/// <summary>
/// Circuit-scoped: which sections this user is offered (asked once), and what «+ New» was asked to create. The page that
/// creates it takes the request — at once when it is already open, otherwise after the navigation to it.
/// </summary>
internal sealed class KeywardNavigation(
    IStartPageService startPage,
    ICurrentUser currentUser,
    IKeywardWorkspaceContext workspace,
    AuthenticationStateProvider authentication,
    KeywardUiOptions options)
{
    private KeywardNewItem? requested;

    /// <summary>What is offered. Null until <see cref="LoadAsync"/> ran.</summary>
    public KeywardOffer? Offer { get; private set; }

    /// <summary>«+ New» was used; the page on screen takes the request if it is the one to create it.</summary>
    public event Action? NewRequested;

    public async Task<KeywardOffer> LoadAsync()
    {
        if (Offer is { } known)
        {
            return known;
        }

        if (currentUser.UserId is not { } userId)
        {
            return KeywardOffer.Nothing; // no Keyward profile: the page says so; not remembered, the profile may still come
        }

        var roles = await startPage.GetRolesAsync(userId, workspace.TenantId);
        var principal = (await authentication.GetAuthenticationStateAsync()).User;
        bool Shown(KeywardSection section) => section.IsFor(roles) && options.ShowSection?.Invoke(section, principal) != false;
        return Offer = new KeywardOffer(
            [.. KeywardSections.Work.Where(Shown)],
            [.. KeywardSections.Management.Where(Shown)],
            [.. options.ManagementLinks.Where(l => l.Visible?.Invoke(principal) != false)],
            roles.CanManageApplications);
    }

    public void RequestNew(KeywardNewItem item)
    {
        requested = item;
        NewRequested?.Invoke();
    }

    /// <summary>Hands out the pending request once, if it is one of <paramref name="mine"/>.</summary>
    public KeywardNewItem? TakeNew(params ReadOnlySpan<KeywardNewItem> mine)
    {
        if (requested is not { } item || !mine.Contains(item))
        {
            return null;
        }

        requested = null;
        return item;
    }
}

/// <summary>The sections and links one user is offered.</summary>
internal sealed record KeywardOffer(
    IReadOnlyList<KeywardSection> Work,
    IReadOnlyList<KeywardSection> Management,
    IReadOnlyList<KeywardHostLink> ManagementLinks,
    bool CanManageApplications)
{
    public static KeywardOffer Nothing { get; } = new([], [], [], false);

    public bool Has(KeywardSection section) => Work.Contains(section) || Management.Contains(section);

    /// <summary>What this user can create.</summary>
    public IReadOnlyList<KeywardNewItem> New
    {
        get
        {
            List<KeywardNewItem> items = [];
            if (Has(KeywardSection.Vaults))
            {
                items.AddRange([KeywardNewItem.Entry, KeywardNewItem.Vault]);
            }

            if (Has(KeywardSection.Applications) && CanManageApplications)
            {
                items.Add(KeywardNewItem.Application);
            }

            if (Has(KeywardSection.AgentTokens))
            {
                items.Add(KeywardNewItem.AgentToken);
            }

            return items;
        }
    }
}

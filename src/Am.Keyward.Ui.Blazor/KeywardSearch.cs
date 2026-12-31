using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Logging;

namespace Am.Keyward.Ui.Blazor;

/// <summary>
/// The one search over vaults and applications. Circuit-scoped, so the results stay while hits are opened — also when the
/// next hit is on the other page (an entry on the vaults page, a key on the applications page).
/// </summary>
internal sealed class KeywardSearch(
    IVaultService vaultService,
    IProjectService projectService,
    ICurrentUser currentUser,
    IKeywardWorkspaceContext workspace,
    KeywardNavigation navigation,
    IStringLocalizer<SharedResource> localizer,
    ILogger<KeywardSearch> logger)
{
    private CancellationTokenSource? running;

    public string Text { get; private set; } = "";

    /// <summary>From two characters on.</summary>
    public bool Active => Text.Trim().Length >= 2;

    /// <summary>Null while the search runs.</summary>
    public KeywardSearchHits? Hits { get; private set; }

    public string? Error { get; private set; }

    /// <summary>
    /// The hit on screen or about to be: a <see cref="VaultSummary"/>, <see cref="VaultItemSearchHit"/> or
    /// <see cref="ApplicationSearchHit"/>. A page opens it when it arrives from the other one.
    /// </summary>
    public object? Opened { get; set; }

    public event Action? Changed;

    /// <summary>
    /// Debounced. Never blocks typing; a result that arrives after a newer keystroke is dropped, a failure shows with the
    /// results instead of breaking the page.
    /// </summary>
    public async Task SetTextAsync(string text)
    {
        Cancel();
        Text = text;
        Error = null;
        if (!Active)
        {
            Hits = null;
            Opened = null;
            Changed?.Invoke();
            return;
        }

        Changed?.Invoke();
        var search = running = new CancellationTokenSource();
        try
        {
            await Task.Delay(300, search.Token);
            var hits = await FindAsync(text.Trim(), search.Token);
            if (ReferenceEquals(search, running))
            {
                Hits = hits;
                Changed?.Invoke();
            }
        }
        catch (OperationCanceledException)
        {
            // Superseded by a newer keystroke.
        }
        catch (Exception ex)
        {
            if (ReferenceEquals(search, running))
            {
                Hits = KeywardSearchHits.None;
                Error = UserFacingError.Describe(ex, localizer, logger);
                Changed?.Invoke();
            }
        }
    }

    /// <summary>Repeats a running search after something was changed or deleted, so the results never show what is gone.</summary>
    public async Task RefreshAsync()
    {
        if (!Active)
        {
            return;
        }

        Cancel(); // an answer still under way would be older than the change
        Hits = await FindAsync(Text.Trim(), CancellationToken.None);
        Changed?.Invoke();
    }

    public void Clear()
    {
        Cancel();
        Text = "";
        Hits = null;
        Error = null;
        Opened = null;
        Changed?.Invoke();
    }

    private void Cancel()
    {
        var search = running;
        running = null;
        search?.Cancel();
    }

    private async Task<KeywardSearchHits> FindAsync(string query, CancellationToken ct)
    {
        if (currentUser.UserId is not { } userId)
        {
            return KeywardSearchHits.None;
        }

        var tenantId = workspace.TenantId;
        var offer = await navigation.LoadAsync();
        IReadOnlyList<VaultSummary> personal = [], team = [];
        IReadOnlyList<VaultItemSearchHit> entries = [];
        IReadOnlyList<ApplicationSearchHit> applications = [];
        if (offer.Has(KeywardSection.Vaults))
        {
            personal = Named(await vaultService.ListVaultsAsync(userId, ct));
            team = Named(await vaultService.ListSharedVaultsAsync(userId, tenantId, ct));
            entries = await vaultService.SearchItemsAsync(userId, tenantId, query, ct);
        }

        if (offer.Has(KeywardSection.Applications))
        {
            applications = await projectService.SearchAsync(tenantId, userId, query, ct);
        }

        return new KeywardSearchHits(personal, team, entries, applications);

        IReadOnlyList<VaultSummary> Named(IReadOnlyList<VaultSummary> vaults) =>
            [.. vaults.Where(v => v.Name.Contains(query, StringComparison.OrdinalIgnoreCase))];
    }
}

/// <summary>What a search found: vaults by name, entries by their non-secret fields, applications with their keys and tokens.</summary>
internal sealed record KeywardSearchHits(
    IReadOnlyList<VaultSummary> PersonalVaults,
    IReadOnlyList<VaultSummary> TeamVaults,
    IReadOnlyList<VaultItemSearchHit> Entries,
    IReadOnlyList<ApplicationSearchHit> Applications)
{
    public static KeywardSearchHits None { get; } = new([], [], [], []);

    public int Count => PersonalVaults.Count + TeamVaults.Count + Entries.Count + Applications.Count;
}

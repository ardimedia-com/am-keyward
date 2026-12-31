using System.Security.Claims;
using Am.Keyward.Contracts;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Am.Keyward.Ui.Blazor;

/// <summary>
/// Circuit-scoped UI state shared by the embedded Keyward pages: the application ("Project" in code) the
/// user last selected, so switching between the Applications / Software-Secrets / Client-Tokens pages keeps
/// operating on the same application. Purely a UI convenience — every service call still names the project
/// explicitly and is authorized server-side.
/// </summary>
public sealed class KeywardUiState
{
    public Guid? SelectedProjectId { get; set; }

    /// <summary>
    /// Whether the master-detail tree pane (<see cref="KeywardTreePane"/>) is collapsed to its icon rail.
    /// One flag for every page that has such a pane, so the choice carries across Applications / vaults /
    /// groups instead of being re-made per page. Persisted in the browser's localStorage — this field is the
    /// circuit's copy, hydrated once per circuit (see <see cref="TreePaneHydrated"/>).
    /// </summary>
    public bool TreePaneCollapsed { get; set; }

    /// <summary>
    /// Whether <see cref="TreePaneCollapsed"/> has already been read back from localStorage in this circuit.
    /// Without it every page navigation would re-read and briefly render the pane expanded again.
    /// </summary>
    public bool TreePaneHydrated { get; set; }
}

/// <summary>
/// Host-configurable presentation options for the embedded Keyward UI. The host names the product as its
/// users should see it (browser tab, sidebar brand, texts that mention the product) — the default is the
/// neutral "AM KEYWARD".
/// </summary>
public sealed class KeywardUiOptions
{
    public string ProductName { get; set; } = "AM KEYWARD";

    /// <summary>
    /// The installation's public base URL (e.g. <c>https://keyward.example.com</c>), used to build absolute
    /// links in notification e-mails (which are sent from background jobs, outside any request). Optional —
    /// without it, notification mails simply carry no link button.
    /// </summary>
    public string? PublicBaseUrl { get; set; }

    /// <summary>
    /// Language (culture name, e.g. <c>"de"</c>) for e-mails sent from background jobs — the token-expiry
    /// notification — which have no request culture to follow. User-triggered account e-mails (password
    /// reset, confirmation) always use the request culture instead. Null/empty falls back to English.
    /// </summary>
    public string? NotificationLanguage { get; set; }

    /// <summary>
    /// Fixed name of the environment variable the deployed software reads its app token from. Only used to
    /// build the ready-to-run PowerShell snippet shown next to a freshly issued token — Keyward itself never
    /// reads it. Leave it <c>null</c> (the default) to derive a name PER APPLICATION from the application's
    /// name (see <see cref="TokenVariableFor"/>), so two applications on the same host never collide; set it
    /// only when every application of this installation reads the same, fixed variable.
    /// </summary>
    public string? TokenEnvironmentVariableName { get; set; }

    /// <summary>
    /// The variable name to offer for one application: the fixed name if configured, else derived via
    /// <see cref="KeywardTokenConventions.DeriveTokenVariableName"/> — the same convention
    /// <c>Am.Keyward.Client</c> reads the token by.
    /// </summary>
    public string TokenVariableFor(string applicationName) =>
        string.IsNullOrWhiteSpace(TokenEnvironmentVariableName)
            ? KeywardTokenConventions.DeriveTokenVariableName(applicationName)
            : TokenEnvironmentVariableName!;

    /// <summary>
    /// Path the software-client read API is mapped at (the <c>prefix</c> passed to
    /// <c>MapKeywardClientApi</c>). Only used to build the verification call in that same snippet; change it
    /// when the host maps the API somewhere other than the default.
    /// </summary>
    public string ClientApiBasePath { get; set; } = KeywardApiDefaults.BasePath;

    /// <summary>
    /// Which sections the start page and the section menu offer to a user, for a host with roles of its own (e.g. only
    /// some of its users work with applications). Asked in addition to Keyward's own rights, so it can hide a section,
    /// never open one. Null (the default) offers whatever Keyward's rights allow. Navigation only: a host that must keep
    /// users off a page protects the route as well.
    /// </summary>
    public Func<KeywardSection, ClaimsPrincipal, bool>? ShowSection { get; set; }

    /// <summary>The host's own pages that belong to Keyward's administration, listed with Keyward's management pages.</summary>
    public IList<KeywardHostLink> ManagementLinks { get; } = [];
}

/// <summary>Registers the services the embedded Keyward UI pages need (see the README embedding guide).</summary>
public static class KeywardUiServiceCollectionExtensions
{
    public static IServiceCollection AddKeywardUi(this IServiceCollection services, Action<KeywardUiOptions>? configure = null)
    {
        var options = new KeywardUiOptions();
        configure?.Invoke(options);
        services.AddSingleton(options);
        services.AddScoped<KeywardUiState>();
        // What the page head and the start page share per circuit: the offered sections and the one search.
        services.AddScoped<KeywardNavigation>();
        services.AddScoped<KeywardSearch>();
        // Store UTC, display local: per-circuit browser time zone for rendering timestamps (see LocalTime).
        services.AddScoped<BrowserTimeService>();
        // Per-circuit access to the remembered on/off UI preferences in localStorage (see KeywardArea).
        services.AddScoped<KeywardBrowserStorage>();

        // Transient-notification port. The built-in toast host (KeywardToastState + DefaultKeywardNotifier)
        // is the STANDALONE default; a host with its own toasts (e.g. BlazorBlueprint's BbToast) overrides
        // IKeywardNotifier — registered with TryAdd so that host registration simply wins. The state is always
        // registered (the built-in host reads it; it just stays empty when a host override is used).
        services.AddScoped<KeywardToastState>();
        services.TryAddScoped<IKeywardNotifier, DefaultKeywardNotifier>();
        // Every Keyward page injects IStringLocalizer<SharedResource>; register localization so the host
        // does not have to (idempotent — a host's own AddLocalization call is unaffected). The resource
        // location is declared on THIS assembly (AssemblyInfo.cs), independent of the host's ResourcesPath.
        services.AddLocalization();
        return services;
    }
}

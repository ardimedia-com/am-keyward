namespace Am.Keyward.Contracts;

/// <summary>
/// Wire-level defaults shared by the server (endpoint mapping) and the client (request paths), so both
/// sides agree on the same values without either referencing the other.
/// </summary>
public static class KeywardApiDefaults
{
    /// <summary>
    /// Default base path the APIs are mapped at (<c>MapKeywardApi</c> / <c>MapKeywardClientApi</c>) and the
    /// client requests against. A host that maps the API elsewhere passes its own prefix on both sides.
    /// </summary>
    public const string BasePath = "/keyward/api/v1";

    /// <summary>
    /// Path of a vault item's shareable deep link on the Keyward host, followed by <c>/{base62-public-id}</c>.
    /// The UI serves it; the agent API hands it out so an assistant can point a person to the entry.
    /// </summary>
    public const string EntryLinkPath = "/amkeyward/e";

    /// <summary>
    /// Path of the applications page on the Keyward host. Query parameters (build them with
    /// <see cref="ApplicationLink"/>):
    /// <list type="bullet">
    /// <item><c>?app={id}</c> opens one application;</item>
    /// <item><c>&amp;tab=data</c> its keys and values, <c>&amp;tab=tokens</c> its app tokens (also <c>application</c>,
    /// <c>envs</c>, <c>monitoring</c>, <c>stats</c>);</item>
    /// <item><c>&amp;key={configuration key}</c> (URL-encoded, e.g. <c>Bexio%3AApiToken</c>) opens that key on the data tab —
    /// it implies <c>tab=data</c>;</item>
    /// <item><c>&amp;env={environment}</c> together with <c>key</c> puts the cursor into that environment's «new value»
    /// field.</item>
    /// </list>
    /// A link is never a credential: the page applies it only within what the signed-in person may see, and it never
    /// reveals a value. An unknown key or environment opens the data tab with a short notice.
    /// </summary>
    public const string ApplicationsPath = "/amkeyward/applications";

    /// <summary>
    /// Builds a path on the applications page (see <see cref="ApplicationsPath"/>): the application, optionally a tab,
    /// and optionally one key (with <c>tab=data</c>, so older pages still land on the right tab) and one of its
    /// environments. Key and environment are URL-encoded; an environment without a key is ignored.
    /// </summary>
    public static string ApplicationLink(Guid applicationId, string? tab = null, string? key = null, string? environment = null)
    {
        var link = $"{ApplicationsPath}?app={applicationId}";
        if (string.IsNullOrWhiteSpace(key))
        {
            return string.IsNullOrWhiteSpace(tab) ? link : $"{link}&tab={Uri.EscapeDataString(tab.Trim())}";
        }

        link += $"&tab=data&key={Uri.EscapeDataString(key.Trim())}";
        return string.IsNullOrWhiteSpace(environment) ? link : $"{link}&env={Uri.EscapeDataString(environment.Trim())}";
    }

    /// <summary>Path of the signed-in user's own agent tokens page on the Keyward host.</summary>
    public const string AgentTokensPath = "/amkeyward/agent-tokens";

    /// <summary>`reason` of a 404 from <c>GET /secrets/{key}</c>: the application has no such key.</summary>
    public const string UnknownKeyReason = "unknown-key";

    /// <summary>`reason` of a 404 from <c>GET /secrets/{key}</c>: the key holds no value in the token's environment.</summary>
    public const string NoValueReason = "no-value";

    /// <summary>`reason` of a 400 from <c>GET /secrets/{key}</c>: the key is not a valid configuration key (e.g. an entry name with spaces).</summary>
    public const string InvalidKeyReason = "invalid-key";

    /// <summary>
    /// Request header that marks a state-changing call to the cookie-authenticated management API
    /// (<c>MapKeywardApi</c>) as deliberate. Such a call must carry either <c>Content-Type: application/json</c> or this
    /// header (any value) — neither can be produced by a cross-site HTML form, so a forged request from another site is
    /// refused (415). Use it for calls without a JSON body (DELETE, rotate without a body).
    /// </summary>
    public const string ManagementRequestHeader = "X-Keyward-Request";
}

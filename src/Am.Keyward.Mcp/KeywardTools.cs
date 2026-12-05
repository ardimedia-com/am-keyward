using System.ComponentModel;
using System.Text;
using Am.Keyward.Contracts;
using ModelContextProtocol.Server;

namespace Am.Keyward.Mcp;

/// <summary>
/// The MCP tools. Every answer is plain text for the assistant and NEVER contains a secret value: creating and
/// updating send values without echoing them, and a revealed value goes to the clipboard only. The application
/// tools set up an application for the software-client API and answer with the link where a person pastes the
/// values and issues the app token. Everything KEYWARD's data holds (names, URLs, notes) is shown as
/// <see cref="ToolText.Data">⟦data⟧</see>, never as free text the assistant could mistake for an instruction.
/// </summary>
[McpServerToolType]
internal sealed class KeywardTools(KeywardAgentClient keyward, ISecretClipboard clipboard)
{
    public static readonly TimeSpan ClipboardLifetime = TimeSpan.FromSeconds(30);

    private const string DataNotice = ToolText.DataNotice;

    [McpServerTool(Name = "list_vaults", ReadOnly = true), Description("Lists the KEYWARD vaults this agent token may reach." + DataNotice)]
    public async Task<string> ListVaultsAsync(CancellationToken ct)
    {
        var result = await keyward.ListVaultsAsync(ct);
        if (!result.Ok) return result.Error!;
        return result.Value is { Count: > 0 } vaults
            ? string.Join('\n', vaults.Select(v => $"{v.Id}  {ToolText.Data(v.Name)}"))
            : "No vault is reachable with this token.";
    }

    [McpServerTool(Name = "list_items", ReadOnly = true), Description("Lists the folders and entries (names and types only) of one vault." + DataNotice)]
    public async Task<string> ListItemsAsync([Description("The vault id from list_vaults.")] Guid vaultId, CancellationToken ct)
    {
        var result = await keyward.TreeAsync(vaultId, ct);
        if (!result.Ok) return result.Error!;

        var tree = result.Value!;
        var text = new StringBuilder($"Vault {ToolText.Data(tree.VaultName)} ({tree.VaultId})\n");
        void Write(Guid? folderId, string indent)
        {
            foreach (var folder in tree.Folders.Where(f => f.ParentFolderId == folderId).OrderBy(f => f.Name))
            {
                text.AppendLine($"{indent}[folder] {ToolText.Data(folder.Name)}  ({folder.Id})");
                Write(folder.Id, indent + "  ");
            }

            foreach (var item in tree.Items.Where(i => i.FolderId == folderId).OrderBy(i => i.Name))
            {
                text.AppendLine($"{indent}{ToolText.Data(item.Name)}  [{ToolText.Clean(item.Type)}]  ({item.Id})");
            }
        }

        Write(null, "  ");
        return text.ToString().TrimEnd();
    }

    [McpServerTool(Name = "search", ReadOnly = true), Description("Finds entries by name across the reachable vaults (at least 2 characters)." + DataNotice)]
    public async Task<string> SearchAsync([Description("Part of the entry name.")] string query, CancellationToken ct)
    {
        var result = await keyward.SearchAsync(query, ct);
        if (!result.Ok) return result.Error!;
        return result.Value is { Count: > 0 } hits
            ? string.Join('\n', hits.Select(h => $"{ToolText.Data(h.Name)}  [{ToolText.Clean(h.Type)}]  ({h.Id}, vault {h.VaultId})"))
            : "No entry matches.";
    }

    [McpServerTool(Name = "get_item", ReadOnly = true), Description("Shows one entry without its secret: name, type, link, version and — for a Login — URL, user name and whether it has a 2FA key (one-time codes)." + DataNotice)]
    public async Task<string> GetItemAsync([Description("The entry id.")] Guid itemId, CancellationToken ct)
    {
        var result = await keyward.GetItemAsync(itemId, ct);
        if (!result.Ok) return result.Error!;

        var item = result.Value!;
        var text = new StringBuilder()
            .AppendLine($"{ToolText.Data(item.Name)}  [{ToolText.Clean(item.Type)}]  ({item.Id})")
            .AppendLine($"Link: {keyward.AbsoluteLink(item.Link)}")
            .AppendLine($"Version: {item.VersionId}");
        if (item.Url is not null) text.AppendLine($"URL: {ToolText.Data(item.Url)}");
        if (item.Username is not null) text.AppendLine($"User name: {ToolText.Data(item.Username)}");
        if (item.HasTotp) text.AppendLine("2FA: yes — one-time codes via get_totp_code (if permitted) or request_reveal with field Totp.");
        return text.ToString().TrimEnd();
    }

    [McpServerTool(Name = "create_login"), Description("Stores a Login (URL, user name, password, note and optionally its 2FA key) in a vault. Password and 2FA key are never shown back; the answer is the entry link to give to the person.")]
    public async Task<string> CreateLoginAsync(
        [Description("The vault id from list_vaults.")] Guid vaultId,
        [Description("Entry name, e.g. the service.")] string name,
        [Description("Sign-in URL.")] string? url = null,
        [Description("User name.")] string? username = null,
        [Description("Password.")] string? password = null,
        [Description("Note, e.g. where the credential came from.")] string? note = null,
        [Description("Optional folder id from list_items.")] Guid? folderId = null,
        [Description("2FA key: the secret (letters A–Z, digits 2–7) or the otpauth://totp/… link from the QR code a website shows when 2FA is switched on. Only if the person gave it to you for exactly this.")] string? totp = null,
        CancellationToken ct = default)
    {
        var result = await keyward.CreateItemAsync(vaultId, new AgentCreateItemRequest("Login", name, folderId, url, username, password, note, Totp: totp), ct);
        return result.Ok ? Written("Stored", result.Value!) : result.Error!;
    }

    [McpServerTool(Name = "create_item"), Description("Stores a non-Login entry: SecureNote, ApiCredential, ConnectionString or Generic. The value is never shown back.")]
    public async Task<string> CreateItemAsync(
        [Description("The vault id from list_vaults.")] Guid vaultId,
        [Description("SecureNote, ApiCredential, ConnectionString or Generic.")] string type,
        [Description("Entry name.")] string name,
        [Description("The secret value or note text.")] string value,
        [Description("Optional folder id from list_items.")] Guid? folderId = null,
        CancellationToken ct = default)
    {
        var result = await keyward.CreateItemAsync(vaultId, new AgentCreateItemRequest(type, name, folderId, Value: value), ct);
        return result.Ok ? Written("Stored", result.Value!) : result.Error!;
    }

    [McpServerTool(Name = "update_item"), Description("Changes an entry. A Login changes field by field (fields left out stay as they are); other types change their whole value. Requires the version from get_item (or from the answer of the last create/update/move): if the entry was changed in between, the update is refused (412) — call get_item again, check the entry and retry with its new version.")]
    public async Task<string> UpdateItemAsync(
        [Description("The entry id.")] Guid itemId,
        [Description("The version from get_item (required), so a change made in between is not overwritten.")] Guid versionId,
        [Description("New name.")] string? name = null,
        [Description("Login: new URL.")] string? url = null,
        [Description("Login: new user name.")] string? username = null,
        [Description("Login: new password.")] string? password = null,
        [Description("Login: new note.")] string? note = null,
        [Description("Other types: the new value.")] string? value = null,
        [Description("Login: new 2FA key (secret or otpauth://totp/… link); an empty string removes it.")] string? totp = null,
        CancellationToken ct = default)
    {
        var result = await keyward.UpdateItemAsync(itemId, versionId, new AgentUpdateItemRequest(name, url, username, password, note, value, totp), ct);
        return result.Ok ? Written("Updated", result.Value!) : result.Error!;
    }

    [McpServerTool(Name = "move_item"), Description("Moves an entry into another folder and/or another reachable vault (folder ids from list_items). Entries cannot be deleted by an agent. The entry link stays the same.")]
    public async Task<string> MoveItemAsync(
        [Description("The entry id.")] Guid itemId,
        [Description("The target vault id (the same vault to change only the folder).")] Guid vaultId,
        [Description("The target folder id; omit for the vault's top level.")] Guid? folderId = null,
        CancellationToken ct = default)
    {
        var result = await keyward.MoveItemAsync(itemId, new AgentMoveItemRequest(vaultId, folderId), ct);
        return result.Ok ? Written("Moved", result.Value!) : result.Error!;
    }

    [McpServerTool(Name = "request_reveal"), Description("Asks to see one secret: 'Password', 'Note' or 'Totp' (the current one-time code, generated when it is copied) of a Login, 'Value' of other types. Often simpler: give the person the entry link from get_item — they open the entry in KEYWARD and copy the value themselves. A reveal must be approved by the person the token belongs to in KEYWARD (the «AI agent tokens» page, linked in the answer) within 5 minutes; then call consume_reveal. The value is copied to the clipboard, never returned to you.")]
    public async Task<string> RequestRevealAsync(
        [Description("The entry id.")] Guid itemId,
        [Description("Password, Note, Totp or Value.")] string field,
        [Description("Why the value is needed — shown to the person who decides.")] string reason,
        CancellationToken ct)
    {
        if (!clipboard.IsAvailable)
        {
            return "Revealing needs the Windows or macOS clipboard, which is not available here; nothing was requested.";
        }

        var result = await keyward.RequestRevealAsync(itemId, new AgentRevealRequestBody(field, reason), ct);
        if (!result.Ok) return result.Error!;

        var request = result.Value!;
        return $"Reveal request {request.Id} is waiting for approval until {Deadline(request.ExpiresAt)}. "
            + $"Ask the person to approve it on «AI agent tokens»: {ApprovalLink}, then call consume_reveal with this id. "
            + $"Or the person opens the entry and copies the value there: {keyward.AbsoluteLink(request.ItemLink)}";
    }

    /// <summary>The page where the token's owner approves a reveal — handed out in full so nobody has to find it.</summary>
    private string ApprovalLink => keyward.AbsoluteLink(KeywardApiDefaults.AgentTokensPath);

    /// <summary>
    /// The approval deadline in the local time of the computer the MCP server runs on — the person's own clock — with
    /// UTC beside it, so a five-minute window is not misread by an hour.
    /// </summary>
    private static string Deadline(DateTimeOffset expiresAt) =>
        $"{expiresAt.ToLocalTime():HH:mm} local time ({expiresAt.ToUniversalTime():HH:mm} UTC)";

    [McpServerTool(Name = "consume_reveal"), Description("After the person approved a reveal request: copies the value to the clipboard of this computer (cleared after 30 seconds; on Windows kept out of clipboard history). The value itself is not returned. Works once.")]
    public async Task<string> ConsumeRevealAsync([Description("The id from request_reveal.")] Guid requestId, CancellationToken ct)
    {
        if (!clipboard.IsAvailable)
        {
            return "Revealing needs the Windows or macOS clipboard, which is not available here.";
        }

        var state = await keyward.GetRevealAsync(requestId, ct);
        if (!state.Ok) return state.Error!;
        switch (state.Value!.Status)
        {
            case "Pending":
                return $"Not approved yet — the person can decide until {Deadline(state.Value.ExpiresAt)} on {ApprovalLink}. Try again after they approved.";
            case "Approved":
                break;
            default:
                return $"The request is {ToolText.Clean(state.Value.Status)}; nothing to copy. Ask again with request_reveal if still needed, "
                    + $"or let the person copy the value from the entry: {keyward.AbsoluteLink(state.Value.ItemLink)}";
        }

        // The approval can be used once: make sure the value has somewhere to go before using it up.
        if (clipboard.Probe() is { } problem)
        {
            return $"The clipboard cannot be used right now ({ToolText.Clean(problem)}). The approved request was NOT used: "
                + "call consume_reveal again once the clipboard is free, before the approval expires.";
        }

        var result = await keyward.ConsumeRevealAsync(requestId, ct);
        if (!result.Ok) return result.Error!;

        try
        {
            clipboard.CopyAndClearLater(result.Value!.Value, ClipboardLifetime);
        }
        catch (Exception ex) when (ex is InvalidOperationException or PlatformNotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
            return $"The value was fetched but could not be put on the clipboard ({ToolText.Clean(ex.Message)}); it was discarded and the request is used up. "
                + $"Ask again with request_reveal, or let the person copy the value from the entry: {keyward.AbsoluteLink(state.Value.ItemLink)}";
        }

        var what = result.Value.Field == "Totp" ? "one-time code" : ToolText.Clean(result.Value.Field).ToLowerInvariant();
        return $"The {what} is on the clipboard for {ClipboardLifetime.TotalSeconds:0} seconds. "
            + "Tell the person to paste it now; the value was not shared with you.";
    }

    [McpServerTool(Name = "get_totp_code"), Description("Returns the current one-time code (2FA) of a Login with a 2FA key, e.g. to finish a sign-in the person asked you to do. Needs the token permission «one-time codes»; every code is logged. Without it, use request_reveal with field Totp (the person approves, the code goes to the clipboard).")]
    public async Task<string> GetTotpCodeAsync([Description("The entry id.")] Guid itemId, CancellationToken ct)
    {
        var result = await keyward.GetTotpCodeAsync(itemId, ct);
        if (!result.Ok) return result.Error!;

        return $"One-time code: {result.Value!.Code} (valid for {result.Value.SecondsLeft} more seconds).";
    }

    [McpServerTool(Name = "list_applications", ReadOnly = true), Description("Lists the KEYWARD applications (software-client API) this agent token may manage: environments, keys and per environment whether a value is set. Never a value." + DataNotice)]
    public async Task<string> ListApplicationsAsync(CancellationToken ct)
    {
        var result = await keyward.ListApplicationsAsync(ct);
        if (!result.Ok) return result.Error!;
        return result.Value is { Count: > 0 } applications
            ? string.Join("\n\n", applications.Select(Describe))
            : "No application is reachable with this token.";
    }

    [McpServerTool(Name = "create_application"), Description("Creates an application for the software-client API (the token needs «may create new applications»). It starts with the tenant's default environments; environments listed here are added. Answers with the link for the person." + DataNotice)]
    public async Task<string> CreateApplicationAsync(
        [Description("Application name, e.g. the program that reads the secrets (Am.PionexCom.Cmd.BotWatch).")] string name,
        [Description("Environments it needs, e.g. [\"Production\"].")] string[]? environments = null,
        CancellationToken ct = default)
    {
        var result = await keyward.CreateApplicationAsync(new AgentCreateApplicationRequest(name, environments), ct);
        return result.Ok ? $"Created.\n{Describe(result.Value!)}" : result.Error!;
    }

    [McpServerTool(Name = "add_environment"), Description("Adds an environment (e.g. Staging) to an application." + DataNotice)]
    public async Task<string> AddEnvironmentAsync(
        [Description("The application id from list_applications.")] Guid applicationId,
        [Description("Environment name.")] string name,
        CancellationToken ct = default)
    {
        var result = await keyward.AddEnvironmentAsync(applicationId, new AgentAddEnvironmentRequest(name), ct);
        return result.Ok ? $"Environment added.\n{Describe(result.Value!)}" : result.Error!;
    }

    [McpServerTool(Name = "create_secret_key"), Description("Creates a secret key in an application as a placeholder («not set»), e.g. Section:ApiKey. The person pastes the value in KEYWARD via the returned link. Prefer this over set_secret_value whenever you do not legitimately hold the value.")]
    public async Task<string> CreateSecretKeyAsync(
        [Description("The application id from list_applications.")] Guid applicationId,
        [Description("The configuration key, e.g. PionexOwnerBotWatch:ApiKey.")] string key,
        CancellationToken ct = default)
    {
        var result = await keyward.CreateSecretAsync(applicationId, new AgentCreateSecretRequest(key), ct);
        return result.Ok
            ? $"Key {ToolText.Data(result.Value!.Key)} created, not set yet. Link for the person to paste the value: {keyward.AbsoluteLink(result.Value.Link)}"
            : result.Error!;
    }

    [McpServerTool(Name = "set_secret_value"), Description("Sets a secret key's value in one environment, write-only (the value is never shown back). The value must NOT come from the chat unless the user explicitly provided it for exactly this purpose; if you do not legitimately hold it, use create_secret_key and give the person the link instead. Creates the key if it does not exist yet.")]
    public async Task<string> SetSecretValueAsync(
        [Description("The application id from list_applications.")] Guid applicationId,
        [Description("The configuration key, e.g. PionexOwnerBotWatch:ApiSecret.")] string key,
        [Description("The environment, e.g. Production.")] string environment,
        [Description("The value.")] string value,
        CancellationToken ct = default)
    {
        var current = await keyward.GetApplicationAsync(applicationId, ct);
        if (!current.Ok) return current.Error!;

        var existing = current.Value!.Keys.FirstOrDefault(k => string.Equals(k.Key, key, StringComparison.OrdinalIgnoreCase));
        var result = existing is null
            ? await keyward.CreateSecretAsync(applicationId, new AgentCreateSecretRequest(key, environment, value), ct)
            : await keyward.SetSecretValueAsync(applicationId, existing.Key, new AgentSetSecretValueRequest(environment, value),
                existing.Values.FirstOrDefault(v => string.Equals(v.Environment, environment, StringComparison.OrdinalIgnoreCase))?.VersionId, ct);
        return result.Ok
            ? $"Value of {ToolText.Data(result.Value!.Key)} in {ToolText.Data(result.Value.Environment)} set (version {result.Value.VersionId}). Link for the person: {keyward.AbsoluteLink(result.Value.Link)}"
            : result.Error!;
    }

    [McpServerTool(Name = "list_app_tokens", ReadOnly = true), Description("Lists an application's app tokens: name, environment, status, expiry, last access and heartbeat monitoring. Never a token value; issuing, rotating and revoking stay with people (link in list_applications)." + DataNotice)]
    public async Task<string> ListAppTokensAsync([Description("The application id from list_applications.")] Guid applicationId, CancellationToken ct)
    {
        var result = await keyward.ListApplicationTokensAsync(applicationId, ct);
        if (!result.Ok) return result.Error!;
        if (result.Value is not { Count: > 0 } tokens) return "The application has no app tokens.";

        return string.Join('\n', tokens.Select(t =>
            $"{ToolText.Data(t.Name)}  [{ToolText.Data(t.Environment)}, {ToolText.Clean(t.Status)}]  ({t.Id})"
            + (t.ExpiresAt is { } expires ? $"  expires {expires:yyyy-MM-dd}" : "")
            + (t.LastAccessAt is { } last ? $"  last access {last:yyyy-MM-dd HH:mm} UTC from {ToolText.Clean(t.LastAccessIp ?? "?")}" : "  never used")
            + (t.Monitor is { Enabled: true } m ? $"  monitor {ToolText.Clean(m.State)} (max silence {m.MaxSilenceMinutes} min)" : "")));
    }

    [McpServerTool(Name = "get_app_statistics", ReadOnly = true), Description("Shows an application's app-token access statistics: requests per day, client addresses and access alerts.")]
    public async Task<string> GetAppStatisticsAsync(
        [Description("The application id from list_applications.")] Guid applicationId,
        [Description("How many days back (1–90).")] int days = 30,
        CancellationToken ct = default)
    {
        var result = await keyward.GetApplicationStatisticsAsync(applicationId, days, ct);
        if (!result.Ok) return result.Error!;

        var stats = result.Value!;
        var text = new StringBuilder();
        foreach (var token in stats.Daily.GroupBy(d => d.TokenId))
        {
            text.AppendLine($"Token {token.Key}: {token.Sum(d => d.Requests)} requests in {days} days, last day {token.Max(d => d.Date):yyyy-MM-dd}");
        }

        foreach (var address in stats.Addresses)
        {
            text.AppendLine($"Token {address.TokenId}: {ToolText.Clean(address.IpAddress)} seen {address.FirstSeenAt:yyyy-MM-dd} – {address.LastSeenAt:yyyy-MM-dd}");
        }

        foreach (var alert in stats.Alerts)
        {
            text.AppendLine($"Alert {ToolText.Clean(alert.Kind)} for token {alert.TokenId} at {alert.CreatedAt:yyyy-MM-dd HH:mm} UTC{(alert.IpAddress is null ? "" : $" from {ToolText.Clean(alert.IpAddress)}")}");
        }

        return text.Length == 0 ? "No access recorded." : text.ToString().TrimEnd();
    }

    [McpServerTool(Name = "list_expiring", ReadOnly = true), Description("Lists what runs out within the next days, soonest first: rotation dates of application values (overdue ones included), app-token expiries, and your own agent tokens. Each line has the link where a person renews it. Never a value." + DataNotice)]
    public async Task<string> ListExpiringAsync(
        [Description("How many days ahead (1–365).")] int days = 30,
        CancellationToken ct = default)
    {
        var result = await keyward.ListExpiringAsync(days, ct);
        if (!result.Ok) return result.Error!;

        var expiring = result.Value!;
        var text = new StringBuilder();
        foreach (var entry in expiring.Entries)
        {
            var when = entry.DaysLeft switch
            {
                < 0 => $"OVERDUE since {entry.DueAt:yyyy-MM-dd}",
                0 => $"{entry.DueAt:yyyy-MM-dd} (today)",
                1 => $"{entry.DueAt:yyyy-MM-dd} (tomorrow)",
                _ => $"{entry.DueAt:yyyy-MM-dd} (in {entry.DaysLeft} days)",
            };
            var what = entry.Kind switch
            {
                "SecretValue" => $"value {ToolText.Data(entry.Name)} of {ToolText.Data(entry.Application)} [{ToolText.Data(entry.Environment)}]{(entry.ValueSet == false ? " (no value yet)" : "")}",
                "AppToken" => $"app token {ToolText.Data(entry.Name)} of {ToolText.Data(entry.Application)} [{ToolText.Data(entry.Environment)}]",
                _ => $"your agent token {ToolText.Data(entry.Name)}",
            };
            text.AppendLine($"{when}  {what}{(string.IsNullOrWhiteSpace(entry.Note) ? "" : $"  note: {ToolText.Data(entry.Note)}")}  {keyward.AbsoluteLink(entry.Link)}");
        }

        if (text.Length == 0)
        {
            text.AppendLine($"Nothing runs out within {expiring.Days} days.");
        }

        if (!expiring.ApplicationsIncluded)
        {
            text.AppendLine("Applications are not included: this agent token may not manage applications.");
        }

        return text.ToString().TrimEnd();
    }

    [McpServerTool(Name = "set_rotation"), Description("Sets when a value of an application key must be renewed (advisory: it never blocks a read; KEYWARD sends notices 30/20/10 days ahead, then daily) and/or the rotation note — how a new value is obtained. Never put a secret into the note: every agent that reaches the application sees it. The value itself is not touched." + DataNotice)]
    public async Task<string> SetRotationAsync(
        [Description("The application id from list_applications.")] Guid applicationId,
        [Description("The configuration key, e.g. SwissPost:ClientSecret.")] string key,
        [Description("The environment, e.g. Production.")] string environment,
        [Description("Renew by this date (yyyy-MM-dd), or \"none\" to remove the date. Omit to keep the current date.")] string? rotateBy = null,
        [Description("Rotation note, e.g. where a new value is issued; an empty string removes it. Omit to keep the current note.")] string? note = null,
        CancellationToken ct = default)
    {
        DateOnly? date = null;
        var clear = string.Equals(rotateBy?.Trim(), "none", StringComparison.OrdinalIgnoreCase);
        if (rotateBy is not null && !clear)
        {
            if (!DateOnly.TryParseExact(rotateBy.Trim(), "yyyy-MM-dd", out var parsed))
            {
                return $"{ToolText.Data(rotateBy)} is not a date; write yyyy-MM-dd, or none to remove the date.";
            }

            date = parsed;
        }

        var result = await keyward.SetRotationAsync(applicationId, key, new AgentSetRotationRequest(environment, date, clear, note), ct);
        if (!result.Ok) return result.Error!;

        var state = result.Value!;
        return $"{ToolText.Data(key)} [{ToolText.Data(state.Environment)}]: "
            + (state.RotateBy is { } due ? $"renew by {due:yyyy-MM-dd}" : "no rotation date")
            + (string.IsNullOrWhiteSpace(state.RotationNote) ? ", no note." : $", note: {ToolText.Data(state.RotationNote)}")
            + (state.Link is { Length: > 0 } link ? $" Link: {keyward.AbsoluteLink(link)}" : "");
    }

    // Names, environments and «set / not set» only — the API never sends a value, and neither does this text.
    private string Describe(AgentApplicationResponse application)
    {
        var text = new StringBuilder()
            .AppendLine($"{ToolText.Data(application.Name)}  ({application.Id}){(application.CreatedByThisToken ? "  [created by this token]" : "")}")
            .AppendLine($"  Environments: {ToolText.DataList(application.Environments)}");
        if (application.Keys.Count == 0)
        {
            text.AppendLine("  Keys: none");
        }

        foreach (var key in application.Keys)
        {
            var states = key.Values.Select(v => $"{ToolText.Data(v.Environment)}={(v.ValueSet ? "set" : "not set")}"
                + (v.RotateBy is { } rotateBy ? $" (renew by {rotateBy:yyyy-MM-dd})" : "")
                + (string.IsNullOrWhiteSpace(v.RotationNote) ? "" : $" note: {ToolText.Data(v.RotationNote)}"));
            text.AppendLine($"  {ToolText.Data(key.Key)}: {string.Join(", ", states)}"
                + (key.Link is { Length: > 0 } keyLink ? $"  link: {keyward.AbsoluteLink(keyLink)}" : ""));
        }

        text.AppendLine($"  Link (keys and values): {keyward.AbsoluteLink(application.Link)}")
            .Append($"  App tokens are issued by a person here: {keyward.AbsoluteLink(application.TokensLink)}");
        return text.ToString();
    }

    private string Written(string verb, AgentItemWrittenResponse written) =>
        $"{verb}: {written.Id} (version {written.VersionId}). Link for the person: {keyward.AbsoluteLink(written.Link)}";
}

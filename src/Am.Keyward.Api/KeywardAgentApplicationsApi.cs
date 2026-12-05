using System.Security.Claims;
using Am.Keyward.Contracts;
using Am.Keyward.Core.Abstractions;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain.Agent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Am.Keyward.Api;

/// <summary>
/// The application part of the agent API (<see cref="AgentScopes.ManageApplications"/>): an assistant sets up an
/// application for the software-client API — the application, its environments and its keys — and hands a person
/// the link to paste the values. It may set a value itself, write-only. App tokens stay with people: there is no
/// endpoint for them, only the link to the page where a person issues one.
/// <para>
/// Every call goes through <see cref="IAgentApplicationService"/>, which decides the token's reach per request and
/// delegates to the services the UI uses. Without the permission the collection endpoints answer 403; anything out
/// of reach answers 404, exactly like something missing. No response carries a value.
/// </para>
/// </summary>
internal static class KeywardAgentApplicationsApi
{
    // The same upper bound the item endpoints apply to any single text field.
    private const int MaxValueLength = 32_768;

    public static void MapAgentApplications(this RouteGroupBuilder group)
    {
        // What the token may do — for «amkeyward-mcp check». Tells nothing beyond the token's own settings.
        group.MapGet("/token", async (ClaimsPrincipal principal, ICurrentUser user, ICurrentTenant tenant,
            IAgentTokenService tokens, CancellationToken ct) =>
        {
            var tokenId = KeywardAgentApi.TokenId(principal);
            var own = await tokens.ListAsync(KeywardAgentApi.UserId(user), KeywardAgentApi.TenantId(tenant), ct);
            var token = own.Single(t => t.Id == tokenId);
            var permissions = Enum.GetValues<AgentScopes>()
                .Where(s => s != AgentScopes.None && token.Scopes.HasFlag(s))
                .Select(s => s.ToString())
                .ToList();
            return Results.Ok(new AgentTokenInfoResponse(
                token.Id, token.Name, permissions, token.VaultIds.Count, token.ApplicationIds.Count,
                token.MayCreateApplications, token.AllowedNetworks, token.ExpiresAt, token.AllAgentVaults, token.AllApplications));
        });

        group.MapGet("/applications", (ClaimsPrincipal principal, IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: true, async () =>
            {
                var list = await applications.ListAsync(KeywardAgentApi.TokenId(principal), ct);
                return Results.Ok(list.Select(ToResponse).ToList());
            }));

        group.MapPost("/applications", (AgentCreateApplicationRequest body, ClaimsPrincipal principal,
            IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: true, async () =>
            {
                var tokenId = KeywardAgentApi.TokenId(principal);
                var id = await applications.CreateAsync(tokenId, body.Name ?? "", body.Environments ?? [], ct);
                var view = await applications.GetAsync(tokenId, id, ct);
                return Results.Created(ApplicationLink(id), ToResponse(view));
            }));

        group.MapGet("/applications/{applicationId:guid}", (Guid applicationId, ClaimsPrincipal principal,
            IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
                Results.Ok(ToResponse(await applications.GetAsync(KeywardAgentApi.TokenId(principal), applicationId, ct)))));

        group.MapPatch("/applications/{applicationId:guid}", (Guid applicationId, AgentRenameApplicationRequest body,
            ClaimsPrincipal principal, IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                var tokenId = KeywardAgentApi.TokenId(principal);
                await applications.RenameAsync(tokenId, applicationId, body.Name ?? "", ct);
                return Results.Ok(ToResponse(await applications.GetAsync(tokenId, applicationId, ct)));
            }));

        group.MapDelete("/applications/{applicationId:guid}", (Guid applicationId, ClaimsPrincipal principal,
            IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                await applications.DeleteAsync(KeywardAgentApi.TokenId(principal), applicationId, ct);
                return Results.NoContent();
            }));

        group.MapPost("/applications/{applicationId:guid}/environments", (Guid applicationId, AgentAddEnvironmentRequest body,
            ClaimsPrincipal principal, IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                var tokenId = KeywardAgentApi.TokenId(principal);
                await applications.AddEnvironmentAsync(tokenId, applicationId, body.Name ?? "", ct);
                return Results.Created(ApplicationLink(applicationId), ToResponse(await applications.GetAsync(tokenId, applicationId, ct)));
            }));

        group.MapPost("/applications/{applicationId:guid}/secrets", (Guid applicationId, AgentCreateSecretRequest body,
            HttpContext http, ClaimsPrincipal principal, IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                if (body.Value is { Length: > MaxValueLength })
                {
                    return BadRequest($"A value may have at most {MaxValueLength} characters.");
                }

                var stored = await applications.CreateSecretAsync(
                    KeywardAgentApi.TokenId(principal), applicationId, body.Key ?? "", body.Environment, body.Value, ct);
                return Written(http, applicationId, body.Key ?? "", body.Environment, stored, StatusCodes.Status201Created);
            }));

        // Replaces (or first sets) one environment's value. Optimistic concurrency like PATCH /items: If-Match with the
        // version from GET /applications, or If-None-Match: * while the environment holds no value yet.
        group.MapPut("/applications/{applicationId:guid}/secrets/{key}", (Guid applicationId, string key, AgentSetSecretValueRequest body,
            HttpContext http, ClaimsPrincipal principal, IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                if (!TryReadPrecondition(http, out var precondition))
                {
                    return Results.Problem(statusCode: StatusCodes.Status428PreconditionRequired,
                        title: "Send If-Match with the value's version (from GET /applications), or If-None-Match: * when it holds no value yet.");
                }

                if (body.Value is null or { Length: 0 } || body.Value.Length > MaxValueLength)
                {
                    return BadRequest($"A value needs 1 to {MaxValueLength} characters.");
                }

                var stored = await applications.SetSecretValueAsync(
                    KeywardAgentApi.TokenId(principal), applicationId, key, body.Environment ?? "", body.Value, precondition, ct);
                return Written(http, applicationId, key, body.Environment, stored, StatusCodes.Status200OK);
            }));

        // Read only: what a person sees on the «Client tokens», «Monitoring» and «Statistics» tabs — never a token.
        group.MapGet("/applications/{applicationId:guid}/tokens", (Guid applicationId, ClaimsPrincipal principal,
            IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                var view = await applications.GetTokensAsync(KeywardAgentApi.TokenId(principal), applicationId, ct);
                var environments = view.Environments.ToDictionary(e => e.Id, e => e.Name);
                return Results.Ok(view.Tokens.Select(t =>
                {
                    var monitor = view.Monitors.FirstOrDefault(m => m.TokenId == t.Id);
                    return new AgentClientTokenResponse(
                        t.Id, t.Name, environments.GetValueOrDefault(t.EnvironmentId, "?"), TokenStatus(t), t.Note, t.CreatedAt,
                        t.ExpiresAt, t.LastAccessAt, t.LastAccessIp,
                        monitor is null ? null : new AgentTokenMonitorResponse(
                            monitor.Enabled, monitor.State.ToString(), monitor.MaxSilenceMinutes, monitor.NextDeadline, monitor.LastStateChangeAt));
                }).ToList());
            }));

        group.MapGet("/applications/{applicationId:guid}/statistics", (Guid applicationId, int? days, ClaimsPrincipal principal,
            IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                var view = await applications.GetStatisticsAsync(KeywardAgentApi.TokenId(principal), applicationId, days ?? 30, ct);
                return Results.Ok(new AgentApplicationStatisticsResponse(
                    view.Daily.Select(d => new AgentDailyAccessResponse(d.TokenId, d.Date, d.RequestCount)).ToList(),
                    view.Addresses.Select(a => new AgentAccessAddressResponse(a.TokenId, a.IpAddress, a.FirstSeenAt, a.LastSeenAt)).ToList(),
                    view.Alerts.Select(a => new AgentAccessAlertResponse(a.TokenId, a.Kind.ToString(), a.IpAddress, a.CreatedAt)).ToList()));
            }));

        // Advisory rotation metadata of one key in one environment — never the value, and no precondition needed:
        // it changes no version.
        group.MapPut("/applications/{applicationId:guid}/secrets/{key}/rotation", (Guid applicationId, string key, AgentSetRotationRequest body,
            ClaimsPrincipal principal, IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                var state = await applications.SetRotationAsync(
                    KeywardAgentApi.TokenId(principal), applicationId, key, body.Environment ?? "", body.RotateBy, body.ClearRotateBy, body.Note, ct);
                return Results.Ok(new AgentSecretValueStateResponse(
                    state.Environment, state.ValueSet, state.VersionId, state.RotateBy, state.RotationNote, KeyLink(applicationId, key, state.Environment)));
            }));

        // What runs out soon. The application part needs «Manage applications»; without it the answer still lists the
        // user's own agent tokens, so any agent can warn about its own expiry.
        group.MapGet("/expiring", async (int? days, ClaimsPrincipal principal, ICurrentUser user, ICurrentTenant tenant, IClock clock,
            IAgentApplicationService applications, IAgentTokenService tokens, CancellationToken ct) =>
        {
            var window = days ?? 30;
            if (window is < 1 or > 365)
            {
                return BadRequest("days must be between 1 and 365.");
            }

            var now = clock.UtcNow;
            var entries = new List<AgentExpiringEntryResponse>();
            var applicationsIncluded = true;
            try
            {
                entries.AddRange((await applications.ListExpiringAsync(KeywardAgentApi.TokenId(principal), window, ct)).Select(e =>
                    new AgentExpiringEntryResponse(
                        e.Kind.ToString(), e.DueAt, CalendarDaysLeft(now, e.DueAt), e.Name, e.ApplicationId, e.Application, e.Environment,
                        e.Kind == AgentExpiringKind.SecretValue ? e.ValueSet : null, e.Note,
                        e.Kind == AgentExpiringKind.SecretValue ? KeyLink(e.ApplicationId, e.Name, e.Environment) : TokensLink(e.ApplicationId))));
            }
            catch (AgentApplicationsNotPermittedException)
            {
                applicationsIncluded = false;
            }

            var own = await tokens.ListAsync(KeywardAgentApi.UserId(user), KeywardAgentApi.TenantId(tenant), ct);
            entries.AddRange(own
                .Where(t => t.IsActive && t.ExpiresAt <= now.AddDays(window))
                .Select(t => new AgentExpiringEntryResponse(
                    "AgentToken", t.ExpiresAt, CalendarDaysLeft(now, t.ExpiresAt), t.Name, null, null, null, null, "",
                    KeywardApiDefaults.AgentTokensPath)));

            return Results.Ok(new AgentExpiringResponse(window, applicationsIncluded, [.. entries.OrderBy(e => e.DueAt)]));
        });

        group.MapPatch("/applications/{applicationId:guid}/secrets/{key}", (Guid applicationId, string key, AgentRenameSecretRequest body,
            ClaimsPrincipal principal, IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                await applications.RenameSecretAsync(KeywardAgentApi.TokenId(principal), applicationId, key, body.Key ?? "", ct);
                return Results.NoContent();
            }));

        group.MapDelete("/applications/{applicationId:guid}/secrets/{key}", (Guid applicationId, string key,
            ClaimsPrincipal principal, IAgentApplicationService applications, CancellationToken ct) =>
            Guarded(collection: false, async () =>
            {
                await applications.DeleteSecretAsync(KeywardAgentApi.TokenId(principal), applicationId, key, ct);
                return Results.NoContent();
            }));
    }

    // One mapping from the service's outcomes to RFC 9457 problems, so every endpoint answers alike.
    private static async Task<IResult> Guarded(bool collection, Func<Task<IResult>> action)
    {
        try
        {
            return await action();
        }
        catch (AgentApplicationsNotPermittedException ex)
        {
            // On a collection the permission is all there is to know; on one application it must not tell existence.
            return collection
                ? Results.Problem(statusCode: StatusCodes.Status403Forbidden, title: ex.Message)
                : KeywardAgentApi.NotFound();
        }
        catch (AgentApplicationNotFoundException)
        {
            return KeywardAgentApi.NotFound();
        }
        catch (AgentApplicationChangeRefusedException ex)
        {
            return Results.Problem(statusCode: StatusCodes.Status403Forbidden, title: ex.Message);
        }
        catch (SecretValueVersionConflictException ex)
        {
            return Results.Problem(statusCode: StatusCodes.Status412PreconditionFailed, title: ex.Message);
        }
        catch (AgentApplicationConflictException ex)
        {
            return Results.Problem(statusCode: StatusCodes.Status409Conflict, title: ex.Message);
        }
        catch (SoftwareResourceNotFoundException)
        {
            // Removed between the reach check and the change (a person deleted it meanwhile).
            return KeywardAgentApi.NotFound();
        }
        catch (InvalidOperationException ex)
        {
            // A race the shared services lost (a concurrent writer, a name taken meanwhile): a conflict, not a 500.
            return Results.Problem(statusCode: StatusCodes.Status409Conflict, title: ex.Message);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(ex.Message);
        }
        catch (UnauthorizedAccessException)
        {
            // A guard inside the shared services (e.g. the user lost a role mid-request): out of reach.
            return KeywardAgentApi.NotFound();
        }
    }

    // Calendar days (UTC) as a person counts them: a rotation date 10 days ahead is «in 10 days», today is 0, the past is
    // negative. (The notice schedule counts differently — ceiling of the remaining time — which suits the mails, not a list.)
    private static int CalendarDaysLeft(DateTimeOffset now, DateTimeOffset dueAt) =>
        DateOnly.FromDateTime(dueAt.UtcDateTime).DayNumber - DateOnly.FromDateTime(now.UtcDateTime).DayNumber;

    private static bool TryReadPrecondition(HttpContext http, out SecretValuePrecondition precondition)
    {
        precondition = new SecretValuePrecondition(null);
        if (http.Request.Headers.IfNoneMatch.ToString().Trim() == "*")
        {
            return true;
        }

        if (KeywardAgentApi.TryReadIfMatch(http, out var version))
        {
            precondition = new SecretValuePrecondition(version);
            return true;
        }

        return false;
    }

    private static IResult Written(HttpContext http, Guid applicationId, string key, string? environment, StoredSecretValue? stored, int statusCode)
    {
        if (stored is not null)
        {
            http.Response.Headers.ETag = $"\"{stored.VersionId}\"";
        }

        // The link goes to the key itself and, when an environment was named, puts the cursor into its «new value» field —
        // the place a person pastes the value an agent could not set.
        var link = KeyLink(applicationId, key, environment);
        var response = new AgentSecretWrittenResponse(
            applicationId, key.Trim(), stored is null ? null : environment?.Trim(), stored is not null, stored?.VersionId, link);
        return statusCode == StatusCodes.Status201Created
            ? Results.Created(link, response)
            : Results.Ok(response);
    }

    private static string TokenStatus(SoftwareClientTokenInfo token) =>
        !token.HasSecret ? "Pending"
        : token.RevokedAt is not null ? "Revoked"
        : token.IsActive ? "Active"
        : "Expired";

    private static AgentApplicationResponse ToResponse(AgentApplicationView view) => new(
        view.Id,
        view.Name,
        view.CreatedByThisToken,
        view.Environments,
        view.Keys.Select(k => new AgentSecretKeyResponse(
            k.Key, k.CreatedByThisToken,
            k.Values.Select(v => new AgentSecretValueStateResponse(v.Environment, v.ValueSet, v.VersionId, v.RotateBy, v.RotationNote)).ToList(),
            KeyLink(view.Id, k.Key))).ToList(),
        DataLink(view.Id),
        TokensLink(view.Id));

    // All links of the agent API come from KeywardApiDefaults.ApplicationLink, the same builder the UI and the notices use.
    private static string ApplicationLink(Guid applicationId) => KeywardApiDefaults.ApplicationLink(applicationId);

    private static string DataLink(Guid applicationId) => KeywardApiDefaults.ApplicationLink(applicationId, "data");

    private static string TokensLink(Guid applicationId) => KeywardApiDefaults.ApplicationLink(applicationId, "tokens");

    /// <summary>The link to one key (its values per environment); with <paramref name="environment"/> the cursor lands in
    /// that environment's «new value» field.</summary>
    internal static string KeyLink(Guid applicationId, string key, string? environment = null) =>
        KeywardApiDefaults.ApplicationLink(applicationId, "data", key, environment);

    private static IResult BadRequest(string title) =>
        Results.Problem(statusCode: StatusCodes.Status400BadRequest, title: title);
}

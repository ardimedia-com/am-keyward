using Am.Keyward.Core.Domain.Agent;
using Am.Keyward.Core.Domain.Software;

namespace Am.Keyward.Core.Application;

/// <summary>
/// One administrator who opted into a notification category and administers the tenant an alert belongs to.
/// The e-mail address is deliberately NOT part of this record: mapping a Keyward user onto a mailbox is the
/// host's identity concern, and a host may deliver through channels other than mail (an in-app message, a
/// chat webhook) where no address exists at all.
/// </summary>
public sealed record KeywardAlertRecipient(Guid UserId, string ExternalId);

/// <summary>One alert as it should read in the notification, with token, project and environment already resolved.</summary>
public sealed record KeywardTokenAlertLine(
    TokenAccessAlertKind Kind,
    string TokenName,
    string ProjectName,
    string EnvironmentName,
    string? IpAddress,
    DateTimeOffset CreatedAt);

/// <summary>One token nearing expiry, with project and environment already resolved.</summary>
public sealed record KeywardTokenExpiryLine(
    string TokenName,
    string ProjectName,
    string EnvironmentName,
    int DaysLeft,
    DateTimeOffset ExpiresAt);

/// <summary>
/// One software-secret value nearing its rotation date, with application and environment already resolved.
/// <paramref name="Note"/> is the value's rotation note (empty when none) — it carries the "how do I get a
/// new one" instruction into the notice, which is the moment somebody actually needs it. The SECRET ITSELF
/// is never part of this record; a notification channel is not a place for secret material.
/// <paramref name="ApplicationId"/> lets the notice link straight to the key in that environment
/// (<c>KeywardApiDefaults.ApplicationLink(ApplicationId, "data", SecretKey, EnvironmentName)</c>); empty when unknown.
/// </summary>
public sealed record KeywardSecretExpiryLine(
    string SecretKey,
    string ProjectName,
    string EnvironmentName,
    int DaysLeft,
    DateTimeOffset ExpiresAt,
    string Note,
    Guid ApplicationId = default);

/// <summary>One AI agent token nearing expiry, for the notice to its owner.</summary>
public sealed record KeywardAgentTokenExpiryLine(Guid TokenId, string TokenName, int DaysLeft, DateTimeOffset ExpiresAt);

/// <summary>
/// An agent asks to see a secret; the token's user decides in the Keyward UI (agent tokens page) before
/// <paramref name="ExpiresAt"/>. <paramref name="Reason"/> is the agent's own text — untrusted, render it as plain
/// text (HTML-encode it in a mail). The secret itself is never part of this record. <paramref name="ItemName"/> is the
/// name at request time; <paramref name="ItemNameBeforeAgentRename"/> is set when an AI agent gave the item that name —
/// show it prominently («renamed by an agent, was …»), it is what defeats a rename-then-ask trick.
/// </summary>
public sealed record KeywardRevealRequestLine(
    Guid RequestId,
    string TokenName,
    string VaultName,
    string ItemName,
    RevealField Field,
    string Reason,
    DateTimeOffset ExpiresAt,
    Guid ItemPublicId,
    string? ItemNameBeforeAgentRename = null);

/// <summary>
/// An emergency copy was made (decision T2352 A+): a manual download, or a nightly copy that FAILED (a successful
/// nightly copy is only audited). <paramref name="ActorName"/> is who downloaded it (null for the nightly job);
/// <paramref name="FileName"/> the file written or offered; <paramref name="Error"/> why a nightly copy failed.
/// </summary>
public sealed record KeywardEmergencyCopyLine(
    bool Nightly,
    bool Succeeded,
    string? ActorName,
    DateTimeOffset At,
    int Entries,
    int Values,
    string? FileName,
    string? Error = null);

/// <summary>
/// Delivers administrative alerts to the administrators who opted into them. Two categories exist and are
/// delivered separately because they have different audiences and frequencies: heartbeat monitoring
/// (a monitored token silent past its deadline, or recovered) and access patterns (a token used from a
/// never-seen IP, or active again after a long silence).
/// <para>
/// This is a PORT, and it is the seam that lets alerts leave an embedded Keyward at all. Detection and the
/// bookkeeping around it are infrastructure and ship with <c>AddKeyward</c>; rendering and delivery need the
/// host's identity (which mailbox belongs to a user), its texts and its transport, so they live here. The
/// standalone shell implements it with Keyward's branded mail; an embedding host SHOULD implement it against
/// its own notification system so the alerts look and route like the rest of that application.
/// </para>
/// <para>
/// When no implementation is registered the alert poller says so once, loudly, instead of discarding alerts
/// in silence — a dead man's switch that cannot reach anyone is worse than none, because it looks healthy.
/// </para>
/// </summary>
public interface IKeywardAlertPresenter
{
    /// <summary>
    /// Whether the HOST decides who hears about an alert. Default <c>false</c>: Keyward filters by its own
    /// per-user opt-ins (the notification switches on the Keyward profile), which is right for the
    /// standalone shell where that profile is the only place to configure them.
    /// <para>
    /// A host with its own subscription model should return <c>true</c>. Keyward then passes every
    /// administrator of the tenant and applies no opt-in of its own, so notifications are configured in ONE
    /// place — the host's. Otherwise the two opt-ins stack: a user subscribed in the host still hears
    /// nothing because a second switch, in a settings page they never visit, defaults to off.
    /// </para>
    /// </summary>
    bool OwnsRecipientSelection => false;

    /// <summary>
    /// Delivers one tenant's fresh alerts of one category to the given recipients. Returns how many
    /// recipients were actually reached; the caller marks the alerts as notified only on a non-zero result,
    /// so a host that is temporarily unable to deliver keeps them pending instead of losing them.
    /// </summary>
    /// <param name="tenantId">The tenant the alerts belong to.</param>
    /// <param name="monitoring"><c>true</c> for heartbeat monitoring, <c>false</c> for access patterns.</param>
    Task<int> NotifyTokenAlertsAsync(
        Guid tenantId,
        bool monitoring,
        IReadOnlyList<KeywardAlertRecipient> recipients,
        IReadOnlyList<KeywardTokenAlertLine> lines,
        CancellationToken ct = default);

    /// <summary>
    /// Delivers one tenant's tokens that are nearing expiry, on the notice schedule. Returns how many
    /// recipients were reached; the caller records the notice only on a non-zero result, so a notice is not
    /// lost while nobody has opted in yet.
    /// </summary>
    Task<int> NotifyTokenExpiryAsync(
        Guid tenantId,
        IReadOnlyList<KeywardAlertRecipient> recipients,
        IReadOnlyList<KeywardTokenExpiryLine> lines,
        CancellationToken ct = default);

    /// <summary>
    /// Delivers one tenant's software-secret values that are nearing their rotation date, on the same notice
    /// schedule as tokens. Returns how many recipients were reached; the caller records the notice only on a
    /// non-zero result. Note that a secret-value expiry is ADVISORY — reads keep working — so the message
    /// should read as "rotate this", not as "this stopped working".
    /// </summary>
    Task<int> NotifySecretExpiryAsync(
        Guid tenantId,
        IReadOnlyList<KeywardAlertRecipient> recipients,
        IReadOnlyList<KeywardSecretExpiryLine> lines,
        CancellationToken ct = default);

    /// <summary>
    /// Tells the user an agent token acts for that it asks to see a secret, which only they can approve. Sent at
    /// once, to that one user, regardless of any opt-in: the request expires within minutes and nobody else can
    /// decide it. Returns how many recipients were reached.
    /// <para>
    /// Has a default that delivers nothing, so a host that has not implemented it yet keeps compiling; the pending
    /// request still shows on the agent tokens page. Implement it so the user hears about requests in time.
    /// </para>
    /// </summary>
    Task<int> NotifyRevealRequestAsync(
        Guid tenantId,
        KeywardAlertRecipient recipient,
        KeywardRevealRequestLine line,
        CancellationToken ct = default) => Task.FromResult(0);

    /// <summary>
    /// AI agent tokens of <paramref name="recipient"/> that expire soon, on the <see cref="ExpiryNoticePolicy"/>
    /// schedule. Only the token's owner can extend it, so this goes to that one user. Returns how many recipients
    /// were reached; 0 keeps the notice pending. The default does nothing — implement it so a token does not simply
    /// stop working one day.
    /// </summary>
    Task<int> NotifyAgentTokenExpiryAsync(
        Guid tenantId,
        KeywardAlertRecipient recipient,
        IReadOnlyList<KeywardAgentTokenExpiryLine> lines,
        CancellationToken ct = default) => Task.FromResult(0);

    /// <summary>
    /// Tells the tenant admins that an emergency copy was downloaded, or that a nightly copy failed. Sent regardless
    /// of any opt-in: a copy of every team secret leaving the server is something every tenant admin must hear about.
    /// Returns how many recipients were reached. The default delivers nothing (the copy is still audited).
    /// </summary>
    Task<int> NotifyEmergencyCopyAsync(
        Guid tenantId,
        IReadOnlyList<KeywardAlertRecipient> recipients,
        KeywardEmergencyCopyLine line,
        CancellationToken ct = default) => Task.FromResult(0);
}

using System.Globalization;
using Am.Keyward.Core.Application;
using Am.Keyward.Core.Domain.Software;
using Am.Keyward.Infrastructure.Monitoring;
using Am.Keyward.Ui.Blazor;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Options;

namespace Am.Keyward.Ui.Blazor.App.Identity;

/// <summary>
/// The standalone shell's <see cref="IKeywardAlertPresenter"/>: renders the alerts as a branded card and
/// mails them, one message per recipient and category. This is the presentation half of what used to be
/// <c>TokenAccessAlertEmailService</c>; the database work now lives in
/// <c>Am.Keyward.Infrastructure.Monitoring.TokenAccessAlertNotificationService</c>, which ships with
/// <c>AddKeyward</c> so an embedded Keyward gets the alerts too.
/// <para>
/// Resolving a Keyward user's mailbox is exactly why this side belongs to the host: the mapping runs through
/// ASP.NET Identity, which the infrastructure layer neither has nor should acquire.
/// </para>
/// </summary>
public sealed class BrandedMailAlertPresenter(
    UserManager<IdentityUser> identityUsers,
    IAccountEmailSender sender,
    IStringLocalizer<SharedResource> loc,
    KeywardUiOptions uiOptions,
    IOptions<MonitoringOptions> monitoringOptions,
    ILogger<BrandedMailAlertPresenter> logger) : IKeywardAlertPresenter
{
    // Mails are rendered by a background job — no browser to detect a viewer zone from — so timestamps
    // use the installation's time zone (Keyward:Monitoring:TimeZone, server-local by default), with the
    // UTC offset appended to keep the instant unambiguous.
    private string FormatTimestamp(DateTimeOffset value) =>
        TimeZoneInfo.ConvertTime(value, monitoringOptions.Value.ResolveTimeZone(logger))
            .ToString("yyyy-MM-dd HH:mm zzz", CultureInfo.InvariantCulture);

    private string FormatDate(DateTimeOffset value) =>
        TimeZoneInfo.ConvertTime(value, monitoringOptions.Value.ResolveTimeZone(logger))
            .ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    // A secret's expiry is a calendar DATE, stored as 23:59:59 UTC of that day. Converting it into the installation
    // zone would show the NEXT day east of UTC; format the UTC date, exactly as the UI does (SecretsPanel).
    private static string FormatExpiryDate(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    public async Task<int> NotifyTokenAlertsAsync(
        Guid tenantId,
        bool monitoring,
        IReadOnlyList<KeywardAlertRecipient> recipients,
        IReadOnlyList<KeywardTokenAlertLine> lines,
        CancellationToken ct = default)
    {
        var (subject, content) = BuildContent(monitoring, lines);
        return await SendAsync(recipients, subject, content, ct).ConfigureAwait(false);
    }

    public async Task<int> NotifyTokenExpiryAsync(
        Guid tenantId,
        IReadOnlyList<KeywardAlertRecipient> recipients,
        IReadOnlyList<KeywardTokenExpiryLine> lines,
        CancellationToken ct = default)
    {
        var (subject, content) = BuildExpiryContent(lines);
        return await SendAsync(recipients, subject, content, ct).ConfigureAwait(false);
    }

    public async Task<int> NotifySecretExpiryAsync(
        Guid tenantId,
        IReadOnlyList<KeywardAlertRecipient> recipients,
        IReadOnlyList<KeywardSecretExpiryLine> lines,
        CancellationToken ct = default)
    {
        var (subject, content) = BuildSecretExpiryContent(lines);
        return await SendAsync(recipients, subject, content, ct).ConfigureAwait(false);
    }

    public async Task<int> NotifyRevealRequestAsync(
        Guid tenantId,
        KeywardAlertRecipient recipient,
        KeywardRevealRequestLine line,
        CancellationToken ct = default)
    {
        var (subject, content) = BuildRevealContent(line);
        return await SendAsync([recipient], subject, content, ct).ConfigureAwait(false);
    }

    public async Task<int> NotifyAgentTokenExpiryAsync(
        Guid tenantId,
        KeywardAlertRecipient recipient,
        IReadOnlyList<KeywardAgentTokenExpiryLine> lines,
        CancellationToken ct = default)
    {
        var extendUrl = string.IsNullOrWhiteSpace(uiOptions.PublicBaseUrl)
            ? null
            : uiOptions.PublicBaseUrl.TrimEnd('/') + KeywardRoutes.AgentTokens;

        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = ResolveNotificationCulture();
        try
        {
            var content = new BrandedEmailContent
            {
                Brand = uiOptions.ProductName,
                Title = loc["Email.AgentExpiry.Title"].Value,
                Paragraphs =
                [
                    .. lines.Select(l => loc["Email.AgentExpiry.Line", l.TokenName, l.DaysLeft, FormatDate(l.ExpiresAt)].Value),
                    loc["Email.AgentExpiry.Outro"].Value,
                ],
                ButtonText = extendUrl is null ? null : loc["Email.AgentExpiry.Button"].Value,
                ActionUrl = extendUrl,
                FooterNote = loc["Email.AgentExpiry.Footer"].Value,
            };
            return await SendAsync([recipient], loc["Email.AgentExpiry.Subject", uiOptions.ProductName].Value, content, ct).ConfigureAwait(false);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    // A download of the emergency copy, or a nightly copy that failed (T2352): every tenant admin is told.
    public async Task<int> NotifyEmergencyCopyAsync(
        Guid tenantId,
        IReadOnlyList<KeywardAlertRecipient> recipients,
        KeywardEmergencyCopyLine line,
        CancellationToken ct = default)
    {
        var pageUrl = string.IsNullOrWhiteSpace(uiOptions.PublicBaseUrl)
            ? null
            : uiOptions.PublicBaseUrl.TrimEnd('/') + KeywardRoutes.EmergencyCopy;

        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = ResolveNotificationCulture();
        try
        {
            var failed = !line.Succeeded;
            var content = new BrandedEmailContent
            {
                Brand = uiOptions.ProductName,
                Title = loc[failed ? "Email.EmergencyCopy.FailedTitle" : "Email.EmergencyCopy.Title"].Value,
                Paragraphs = failed
                    ? [loc["Email.EmergencyCopy.Failed", FormatTimestamp(line.At)].Value, line.Error ?? string.Empty, loc["Email.EmergencyCopy.FailedOutro"].Value]
                    : [loc["Email.EmergencyCopy.Downloaded", line.ActorName ?? "?", FormatTimestamp(line.At), line.Entries, line.Values].Value, loc["Email.EmergencyCopy.Outro"].Value],
                ButtonText = pageUrl is null ? null : loc["Email.EmergencyCopy.Button"].Value,
                ActionUrl = pageUrl,
                FooterNote = loc["Email.EmergencyCopy.Footer"].Value,
            };
            var subject = loc[failed ? "Email.EmergencyCopy.FailedSubject" : "Email.EmergencyCopy.Subject", uiOptions.ProductName].Value;
            return await SendAsync(recipients, subject, content, ct).ConfigureAwait(false);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    // The reason is the agent's untrusted text; BrandedEmail HTML-encodes every paragraph.
    private (string Subject, BrandedEmailContent Content) BuildRevealContent(KeywardRevealRequestLine line)
    {
        var decideUrl = string.IsNullOrWhiteSpace(uiOptions.PublicBaseUrl)
            ? null
            : uiOptions.PublicBaseUrl.TrimEnd('/') + KeywardRoutes.AgentTokens;

        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = ResolveNotificationCulture();
        try
        {
            return (loc["Email.Reveal.Subject", uiOptions.ProductName].Value, new BrandedEmailContent
            {
                Brand = uiOptions.ProductName,
                Title = loc["Email.Reveal.Title"].Value,
                Paragraphs =
                [
                    loc["Email.Reveal.Intro", line.TokenName, loc[$"AgentTokens.Field.{line.Field}"].Value, line.ItemName, line.VaultName, FormatTimestamp(line.ExpiresAt)].Value,
                    // The agent named the entry itself: the name above may be chosen to make the request look harmless.
                    .. string.IsNullOrEmpty(line.ItemNameBeforeAgentRename)
                        ? (string[])[]
                        : [loc["Email.Reveal.RenamedByAgent", line.ItemNameBeforeAgentRename].Value],
                    loc["Email.Reveal.ReasonLabel"].Value,
                    line.Reason,
                    loc["Email.Reveal.Outro"].Value,
                ],
                ButtonText = decideUrl is null ? null : loc["Email.Reveal.Button"].Value,
                ActionUrl = decideUrl,
                FooterNote = loc["Email.Reveal.Footer"].Value,
            });
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    private async Task<int> SendAsync(
        IReadOnlyList<KeywardAlertRecipient> recipients, string subject, BrandedEmailContent content, CancellationToken ct)
    {
        var sent = 0;
        foreach (var recipient in recipients)
        {
            var identityUser = await identityUsers.FindByIdAsync(recipient.ExternalId).ConfigureAwait(false);
            if (identityUser?.Email is not { Length: > 0 } email)
            {
                continue;
            }

            try
            {
                await sender.SendAsync(email, subject, content, ct).ConfigureAwait(false);
                sent++;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Failed to send the Keyward alert notification to {Email}.", email);
            }
        }

        return sent;
    }

    private (string Subject, BrandedEmailContent Content) BuildExpiryContent(IReadOnlyList<KeywardTokenExpiryLine> due)
    {
        // With a configured public base URL the mail carries a button to the Applications page (its
        // «Client-Tokens» tab holds the tokens); without one it stays a plain notification.
        var tokensUrl = string.IsNullOrWhiteSpace(uiOptions.PublicBaseUrl)
            ? null
            : uiOptions.PublicBaseUrl.TrimEnd('/') + KeywardRoutes.Applications;

        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = ResolveNotificationCulture();
        try
        {
            var lines = due
                .Select(x => loc[
                    "Email.TokenExpiry.Line",
                    x.TokenName,
                    x.ProjectName,
                    x.EnvironmentName,
                    x.DaysLeft,
                    FormatDate(x.ExpiresAt)].Value)
                .ToList();

            return (loc["Email.TokenExpiry.Subject", uiOptions.ProductName].Value, new BrandedEmailContent
            {
                Brand = uiOptions.ProductName,
                Title = loc["Email.TokenExpiry.Title"].Value,
                Paragraphs =
                [
                    loc["Email.TokenExpiry.Intro"].Value,
                    .. lines,
                    loc["Email.TokenExpiry.Outro"].Value,
                ],
                ButtonText = tokensUrl is null ? null : loc["Email.TokenExpiry.Button"].Value,
                ActionUrl = tokensUrl,
                FooterNote = loc["Email.TokenExpiry.Footer"].Value,
            });
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    private (string Subject, BrandedEmailContent Content) BuildSecretExpiryContent(IReadOnlyList<KeywardSecretExpiryLine> due)
    {
        var dataUrl = string.IsNullOrWhiteSpace(uiOptions.PublicBaseUrl)
            ? null
            : uiOptions.PublicBaseUrl.TrimEnd('/') + KeywardRoutes.Applications;

        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = ResolveNotificationCulture();
        try
        {
            // The rotation note is appended as its own line only where one exists — it is what turns the
            // notice into something actionable ("this is where a new value comes from"). Each value's line links
            // straight to that key with the cursor in the environment's «new value» field (KeywardApiDefaults.ApplicationLink).
            var lines = due
                .SelectMany(x => string.IsNullOrWhiteSpace(x.Note)
                    ? (IEnumerable<(string Text, string? Link)>) [(SecretExpiryLine(x), SecretKeyUrl(x))]
                    : [(SecretExpiryLine(x), SecretKeyUrl(x)), (loc["Email.SecretExpiry.LineNote", x.Note].Value, null)])
                .ToList();

            return (loc["Email.SecretExpiry.Subject", uiOptions.ProductName].Value, new BrandedEmailContent
            {
                Brand = uiOptions.ProductName,
                Title = loc["Email.SecretExpiry.Title"].Value,
                Paragraphs =
                [
                    loc["Email.SecretExpiry.Intro"].Value,
                    .. lines.Select(l => l.Text),
                    loc["Email.SecretExpiry.Outro"].Value,
                ],
                ParagraphLinks = [null, .. lines.Select(l => l.Link)],
                ButtonText = dataUrl is null ? null : loc["Email.SecretExpiry.Button"].Value,
                ActionUrl = dataUrl,
                FooterNote = loc["Email.SecretExpiry.Footer"].Value,
            });
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    /// <summary>The absolute link to the line's key in its environment; null without a public base URL or application.</summary>
    private string? SecretKeyUrl(KeywardSecretExpiryLine x) =>
        string.IsNullOrWhiteSpace(uiOptions.PublicBaseUrl) || x.ApplicationId == Guid.Empty
            ? null
            : uiOptions.PublicBaseUrl.TrimEnd('/')
              + Am.Keyward.Contracts.KeywardApiDefaults.ApplicationLink(x.ApplicationId, "data", x.SecretKey, x.EnvironmentName);

    // A secret past its date is «expired», not «due in 0 (or -3) days».
    private string SecretExpiryLine(KeywardSecretExpiryLine x) => x.DaysLeft <= 0
        ? loc["Email.SecretExpiry.LineExpired", x.SecretKey, x.ProjectName, x.EnvironmentName, FormatExpiryDate(x.ExpiresAt)].Value
        : loc["Email.SecretExpiry.Line", x.SecretKey, x.ProjectName, x.EnvironmentName, x.DaysLeft, FormatExpiryDate(x.ExpiresAt)].Value;

    private (string Subject, BrandedEmailContent Content) BuildContent(bool monitoring, IReadOnlyList<KeywardTokenAlertLine> alerts)
    {
        var tokensUrl = string.IsNullOrWhiteSpace(uiOptions.PublicBaseUrl)
            ? null
            : uiOptions.PublicBaseUrl.TrimEnd('/') + KeywardRoutes.Applications;

        // Outside any request there is no request culture — build the whole message under the configured
        // notification language (English fallback); all localizer lookups happen before the first await.
        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = ResolveNotificationCulture();
        try
        {
            var prefix = monitoring ? "Email.Monitor" : "Email.TokenAccess";
            var lines = alerts
                .Select(a =>
                {
                    var key = a.Kind switch
                    {
                        TokenAccessAlertKind.NewIpAddress => "Email.TokenAccess.Line.NewIp",
                        TokenAccessAlertKind.ResumedAfterSilence => "Email.TokenAccess.Line.Resumed",
                        TokenAccessAlertKind.HeartbeatMissed => "Email.Monitor.Line.Missed",
                        _ => "Email.Monitor.Line.Recovered",
                    };
                    return loc[
                        key,
                        a.TokenName,
                        a.ProjectName,
                        a.EnvironmentName,
                        a.IpAddress ?? "?",
                        FormatTimestamp(a.CreatedAt)].Value;
                })
                .ToList();

            return (loc[prefix + ".Subject", uiOptions.ProductName].Value, new BrandedEmailContent
            {
                Brand = uiOptions.ProductName,
                Title = loc[prefix + ".Title"].Value,
                Paragraphs =
                [
                    loc[prefix + ".Intro"].Value,
                    .. lines,
                    loc[prefix + ".Outro"].Value,
                ],
                ButtonText = tokensUrl is null ? null : loc[prefix + ".Button"].Value,
                ActionUrl = tokensUrl,
                FooterNote = loc[prefix + ".Footer"].Value,
            });
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    private CultureInfo ResolveNotificationCulture()
    {
        if (!string.IsNullOrWhiteSpace(uiOptions.NotificationLanguage))
        {
            try { return CultureInfo.GetCultureInfo(uiOptions.NotificationLanguage); }
            catch (CultureNotFoundException)
            {
                logger.LogWarning("Configured notification language '{Language}' is not a valid culture; falling back to English.", uiOptions.NotificationLanguage);
            }
        }

        return CultureInfo.GetCultureInfo("en");
    }
}

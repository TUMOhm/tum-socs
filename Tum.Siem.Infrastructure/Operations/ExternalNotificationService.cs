// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Mail;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Abstraction for SMTP email delivery (allows deterministic unit testing without a live SMTP server).
/// </summary>
public interface ISmtpDeliveryClient
{
    Task SendAsync(
        string host,
        int port,
        bool useTls,
        string? username,
        string? password,
        string fromAddress,
        IReadOnlyList<string> toAddresses,
        string subject,
        string body,
        CancellationToken cancellationToken);
}

internal sealed class SystemNetSmtpDeliveryClient : ISmtpDeliveryClient
{
    private readonly ExternalNotificationOptions _options;

    public SystemNetSmtpDeliveryClient(ExternalNotificationOptions? options = null)
        => _options = options ?? new ExternalNotificationOptions();

    public async Task SendAsync(
        string host,
        int port,
        bool useTls,
        string? username,
        string? password,
        string fromAddress,
        IReadOnlyList<string> toAddresses,
        string subject,
        string body,
        CancellationToken cancellationToken)
    {
        if (!useTls)
        {
            throw new InvalidOperationException("SMTP delivery requires TLS (EnableSsl = true).");
        }

        string trimmedHost = host.Trim().TrimEnd('.');
        if (AlertChannelManagerService.IsBlockedMetadataHost(trimmedHost))
        {
            throw new InvalidOperationException($"SMTP host '{trimmedHost}' is blocked by SSRF protection.");
        }

        bool isAllowlisted = OutboundHttpSecurity.IsHostAllowlisted(trimmedHost, _options.AllowedHosts);
        if (_options.AllowedHosts.Count > 0 && !isAllowlisted)
        {
            throw new InvalidOperationException($"SMTP host '{trimmedHost}' is not in Notification:AllowedHosts.");
        }

        IPAddress[] resolved = IPAddress.TryParse(trimmedHost, out var literalIp)
            ? new[] { literalIp }
            : await Dns.GetHostAddressesAsync(trimmedHost, cancellationToken).ConfigureAwait(false);
        if (resolved.Length == 0)
        {
            throw new InvalidOperationException($"SMTP host '{trimmedHost}' resolved to no addresses.");
        }

        foreach (IPAddress ip in resolved)
        {
            if (OutboundHttpSecurity.IsBlockedMetadataOrLinkLocalAddress(ip, allowUniqueLocal: isAllowlisted))
            {
                throw new InvalidOperationException($"SMTP host '{trimmedHost}' resolved to blocked metadata/link-local address.");
            }

            if (_options.BlockPrivateIps && !isAllowlisted && OutboundHttpSecurity.IsPrivateOrLoopbackAddress(ip))
            {
                throw new InvalidOperationException($"SMTP host '{trimmedHost}' resolved to blocked private/loopback address.");
            }
        }

        using var client = new SmtpClient(trimmedHost, port)
        {
            EnableSsl = true,
            DeliveryMethod = SmtpDeliveryMethod.Network,
            UseDefaultCredentials = string.IsNullOrWhiteSpace(username)
        };

        if (!string.IsNullOrWhiteSpace(username))
        {
            client.Credentials = new NetworkCredential(username, password ?? string.Empty);
        }

        using var message = new MailMessage
        {
            From = new MailAddress(fromAddress),
            Subject = subject,
            Body = body,
            IsBodyHtml = false
        };

        foreach (string recipient in toAddresses)
        {
            if (!string.IsNullOrWhiteSpace(recipient))
            {
                message.To.Add(recipient.Trim());
            }
        }

        await client.SendMailAsync(message, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>
/// Routes and delivers PII-redacted incident/alert notifications to configured external channels
/// (Slack, Microsoft Teams, Discord, Signed Webhook, SMTP Email) with retries, exponential backoff,
/// SSRF validation, and WORM delivery audit logging.
/// </summary>
public sealed class ExternalNotificationService : IExternalNotificationService
{
    private const int MaxStoredDeliveries = 1_000;
    private static readonly JsonSerializerOptions PayloadJsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly IAlertChannelManagerService _channelManager;
    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly HttpClient? _directHttpClient;
    private readonly ISmtpDeliveryClient _smtpClient;
    private readonly ITamperProofLogStorage? _wormStorage;
    private readonly ExternalNotificationOptions _options;
    private readonly ILogger<ExternalNotificationService> _logger;
    private readonly TimeProvider _time;
    private readonly object _auditLock = new();
    private readonly LinkedList<NotificationDeliveryAuditRecord> _deliveries = new();

    public ExternalNotificationService(
        IAlertChannelManagerService channelManager,
        IHttpClientFactory? httpClientFactory = null,
        HttpClient? directHttpClient = null,
        ISmtpDeliveryClient? smtpClient = null,
        ITamperProofLogStorage? wormStorage = null,
        IOptions<ExternalNotificationOptions>? options = null,
        ILogger<ExternalNotificationService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _channelManager = channelManager ?? throw new ArgumentNullException(nameof(channelManager));
        _httpClientFactory = httpClientFactory;
        _directHttpClient = directHttpClient;
        _smtpClient = smtpClient ?? new SystemNetSmtpDeliveryClient();
        _wormStorage = wormStorage;
        _options = options?.Value ?? new ExternalNotificationOptions();
        _logger = logger ?? NullLogger<ExternalNotificationService>.Instance;
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<int> DispatchAsync(
        string tenantId,
        AlertNotification alert,
        CancellationToken cancellationToken = default)
    {
        var outcomes = await DispatchToChannelsAsync(tenantId, alert, new HashSet<string>(StringComparer.Ordinal), cancellationToken).ConfigureAwait(false);
        return outcomes.Count(o => o.Succeeded);
    }

    public async Task<IReadOnlyList<ChannelDispatchOutcome>> DispatchToChannelsAsync(
        string tenantId,
        AlertNotification alert,
        IReadOnlySet<string> skipChannelIds,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alert);
        ArgumentNullException.ThrowIfNull(skipChannelIds);
        string tid = string.IsNullOrWhiteSpace(tenantId) ? TenantIds.Default : tenantId.Trim();

        var channels = _channelManager.GetEnabledDispatchChannels();
        if (channels.Count == 0)
        {
            return Array.Empty<ChannelDispatchOutcome>();
        }

        string redactedTitle = AiEgressRedactor.Redact(alert.Title ?? string.Empty);
        string redactedDesc = AiEgressRedactor.Redact(alert.Description ?? string.Empty);
        var redactedRules = alert.MatchedRules
            .Select(r => string.IsNullOrWhiteSpace(r.RuleId) ? AiEgressRedactor.Redact(r.RuleTitle) : r.RuleId)
            .ToList();

        // Channels are independent destinations: deliver to all of them at once, so a slow or unresponsive one cannot
        // use up the caller's deadline before the others are even tried.
        var attempted = channels
            .Where(channel => !skipChannelIds.Contains(channel.Id) && MatchesChannel(channel, alert))
            .ToArray();
        var deliveries = attempted
            .Select(channel => DeliverAndAuditAsync(tid, channel, alert, redactedTitle, redactedDesc, redactedRules, cancellationToken))
            .ToArray();
        try
        {
            await Task.WhenAll(deliveries).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Inspected below: channels that already accepted the alert still count.
        }

        // A channel that threw (cancelled mid-delivery) has no outcome: the caller must treat it as not delivered.
        var outcomes = new List<ChannelDispatchOutcome>(attempted.Length);
        for (int i = 0; i < attempted.Length; i++)
        {
            if (deliveries[i].IsCompletedSuccessfully)
            {
                outcomes.Add(new ChannelDispatchOutcome(attempted[i].Id, deliveries[i].Result));
            }
        }

        int deliveredCount = outcomes.Count(o => o.Succeeded);
        if (deliveries.Any(t => t.IsCanceled))
        {
            if (deliveredCount == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            // A destination already accepted the alert: report it, so a caller's retry does not send it there again.
            _logger.LogWarning(
                "External notification dispatch was cancelled after {Delivered} channel(s) accepted the alert; the remaining channels were not completed.",
                deliveredCount);
        }

        return outcomes;
    }

    private async Task<bool> DeliverAndAuditAsync(
        string tenantId,
        DispatchableAlertChannel channel,
        AlertNotification alert,
        string redactedTitle,
        string redactedDesc,
        IReadOnlyList<string> redactedRules,
        CancellationToken cancellationToken)
    {
        var audit = await DeliverWithRetryAsync(
            tenantId,
            channel,
            alert,
            redactedTitle,
            redactedDesc,
            redactedRules,
            cancellationToken).ConfigureAwait(false);

        RecordAudit(audit);
        await AppendWormAuditAsync(audit, cancellationToken).ConfigureAwait(false);
        return audit.Succeeded;
    }

    public IReadOnlyList<NotificationDeliveryAuditRecord> GetRecentDeliveries(string tenantId, int limit = 100)
    {
        string tid = string.IsNullOrWhiteSpace(tenantId) ? TenantIds.Default : tenantId.Trim();
        int bounded = Math.Clamp(limit, 1, MaxStoredDeliveries);

        lock (_auditLock)
        {
            return _deliveries
                .Where(d => string.Equals(d.TenantId, tid, StringComparison.OrdinalIgnoreCase))
                .Take(bounded)
                .ToList();
        }
    }

    internal static bool MatchesChannel(DispatchableAlertChannel channel, AlertNotification alert)
    {
        if (alert.RiskScore < channel.MinRiskScore)
        {
            return false;
        }

        if (channel.SeverityFilter.Count > 0)
        {
            string severity = alert.SeverityBand.ToString();
            if (!channel.SeverityFilter.Any(s => string.Equals(s, severity, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }
        }

        if (channel.RuleTagFilter.Count > 0)
        {
            bool tagMatched =
                channel.RuleTagFilter.Any(tag =>
                    alert.MatchedRules.Any(r =>
                        string.Equals(r.RuleId, tag, StringComparison.OrdinalIgnoreCase) ||
                        r.MitreTechniques.Any(m => string.Equals(m, tag, StringComparison.OrdinalIgnoreCase))) ||
                    alert.MitreTechniques.Any(m => string.Equals(m, tag, StringComparison.OrdinalIgnoreCase)) ||
                    string.Equals(alert.StandardAction, tag, StringComparison.OrdinalIgnoreCase) ||
                    (string.Equals(tag, SelfMonitoringTaxonomy.Category, StringComparison.OrdinalIgnoreCase) &&
                     !string.IsNullOrEmpty(alert.StandardAction) &&
                     alert.StandardAction.StartsWith(SelfMonitoringTaxonomy.Category + "_", StringComparison.OrdinalIgnoreCase)));
            if (!tagMatched)
            {
                return false;
            }
        }

        return true;
    }

    private async Task<NotificationDeliveryAuditRecord> DeliverWithRetryAsync(
        string tenantId,
        DispatchableAlertChannel channel,
        AlertNotification alert,
        string redactedTitle,
        string redactedDesc,
        IReadOnlyList<string> redactedRules,
        CancellationToken cancellationToken)
    {
        string deliveryId = Guid.NewGuid().ToString("N");
        int maxAttempts = NotificationRetryPolicy.MaxAttempts(_options);
        int? lastStatusCode = null;
        string? lastError = null;
        int attempts = 0;

        IReadOnlyList<string> remainingRecipients = channel.SmtpToAddresses;

        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            attempts = attempt;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(NotificationRetryPolicy.AttemptTimeout(_options));

            try
            {
                if (channel.Type == AlertChannelTypes.Email)
                {
                    if (string.IsNullOrWhiteSpace(channel.SmtpHost) ||
                        string.IsNullOrWhiteSpace(channel.SmtpFromAddress) ||
                        remainingRecipients.Count == 0)
                    {
                        lastError = "Incomplete SMTP configuration.";
                        break;
                    }

                    string? smtpSsrfErr = AlertChannelManagerService.ValidateSmtpFields(
                        channel.SmtpHost,
                        channel.SmtpPort ?? 587,
                        channel.SmtpUseTls,
                        channel.SmtpFromAddress,
                        remainingRecipients,
                        _options);
                    if (smtpSsrfErr != null)
                    {
                        lastError = smtpSsrfErr;
                        break;
                    }

                    string subject = $"[TUM-OpenSIEM] [{alert.SeverityBand}] {redactedTitle}";
                    string body = BuildEmailBody(alert, redactedTitle, redactedDesc, redactedRules);
                    await _smtpClient.SendAsync(
                        channel.SmtpHost,
                        channel.SmtpPort ?? 587,
                        channel.SmtpUseTls,
                        channel.SmtpUsername,
                        channel.SmtpPassword,
                        channel.SmtpFromAddress,
                        remainingRecipients,
                        subject,
                        body,
                        timeoutCts.Token).ConfigureAwait(false);

                    return CreateAuditRecord(tenantId, channel, alert, deliveryId, true, attempts, 250, null);
                }

                string? ssrfErr = AlertChannelManagerService.ValidateEndpointUrl(channel.EndpointUrl, _options);
                if (ssrfErr != null)
                {
                    lastError = ssrfErr;
                    break;
                }

                if (Uri.TryCreate(channel.EndpointUrl, UriKind.Absolute, out var endpointUri) &&
                    !string.Equals(endpointUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                {
                    lastError = "External notification delivery requires an HTTPS endpoint URL.";
                    break;
                }

                string payloadJson = BuildHttpPayload(channel.Type, alert, redactedTitle, redactedDesc, redactedRules);
                using var req = new HttpRequestMessage(HttpMethod.Post, channel.EndpointUrl)
                {
                    Content = new StringContent(payloadJson, Encoding.UTF8, "application/json")
                };

                // The same key on every attempt, and on any later redelivery of this alert to this channel, signed or not.
                req.Headers.TryAddWithoutValidation("X-Tum-Delivery", deliveryId);
                req.Headers.TryAddWithoutValidation("Idempotency-Key", $"{alert.AlertId}.{channel.Id}");

                if (!string.IsNullOrEmpty(channel.SigningSecret))
                {
                    long ts = _time.GetUtcNow().ToUnixTimeSeconds();
                    req.Headers.TryAddWithoutValidation("X-Tum-Timestamp", ts.ToString(CultureInfo.InvariantCulture));
                    req.Headers.TryAddWithoutValidation("X-Tum-Signature",
                        AlertChannelManagerService.SignHmacSha256(channel.SigningSecret, ts, payloadJson));
                }

                var client = _directHttpClient ?? _httpClientFactory?.CreateClient(AlertChannelManagerService.HttpClientName)
                    ?? throw new InvalidOperationException("No HttpClient available for external notification delivery.");

                using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                    .ConfigureAwait(false);
                lastStatusCode = (int)resp.StatusCode;

                if (resp.IsSuccessStatusCode)
                {
                    return CreateAuditRecord(tenantId, channel, alert, deliveryId, true, attempts, lastStatusCode, null);
                }

                lastError = $"HTTP {lastStatusCode} ({resp.ReasonPhrase ?? "Error"})";
                if (!NotificationRetryPolicy.IsRetryableHttpStatus(lastStatusCode.Value))
                {
                    break;
                }
            }
            catch (SmtpFailedRecipientsException ex)
            {
                lastError = ex.Message;
                var transient = ex.InnerExceptions
                    .Where(e => IsTransientSmtpStatus(e.StatusCode) && !string.IsNullOrWhiteSpace(e.FailedRecipient))
                    .Select(e => e.FailedRecipient!)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (transient.Count == 0)
                {
                    break; // Do not replay recipients that already succeeded or permanently failed
                }

                remainingRecipients = transient;
            }
            catch (SmtpFailedRecipientException ex)
            {
                lastError = ex.Message;
                if (!IsTransientSmtpStatus(ex.StatusCode) || string.IsNullOrWhiteSpace(ex.FailedRecipient))
                {
                    break;
                }

                remainingRecipients = new[] { ex.FailedRecipient! };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (SmtpException ex)
            {
                lastError = ex.Message;
                if (!NotificationRetryPolicy.IsRetryableSmtpFailure(ex))
                {
                    break;
                }
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }

            TimeSpan backoff = NotificationRetryPolicy.BackoffAfter(_options, attempt);
            if (attempt < maxAttempts && backoff > TimeSpan.Zero)
            {
                await Task.Delay(backoff, _time, cancellationToken).ConfigureAwait(false);
            }
        }

        _logger.LogWarning(
            "External notification delivery failed for channel '{ChannelId}' after {Attempts} attempt(s) (status={StatusCode}).",
            channel.Id,
            attempts,
            lastStatusCode ?? 0);

        return CreateAuditRecord(tenantId, channel, alert, deliveryId, false, attempts, lastStatusCode, lastError);
    }

    private static bool IsTransientSmtpStatus(SmtpStatusCode statusCode)
        => NotificationRetryPolicy.IsTransientSmtpStatus(statusCode);

    private NotificationDeliveryAuditRecord CreateAuditRecord(
        string tenantId,
        DispatchableAlertChannel channel,
        AlertNotification alert,
        string deliveryId,
        bool succeeded,
        int attempts,
        int? statusCode,
        string? error) => new()
        {
            DeliveryId = deliveryId,
            TenantId = tenantId,
            ChannelId = channel.Id,
            ChannelName = channel.Name,
            ChannelType = channel.Type,
            AlertId = alert.AlertId,
            SeverityBand = alert.SeverityBand.ToString(),
            Succeeded = succeeded,
            AttemptCount = attempts,
            StatusCode = statusCode,
            ErrorDetail = error,
            DeliveredAtUtc = _time.GetUtcNow()
        };

    private static string BuildHttpPayload(
        string channelType,
        AlertNotification alert,
        string title,
        string description,
        IReadOnlyList<string> rules)
    {
        return channelType switch
        {
            AlertChannelTypes.Slack => new JsonObject
            {
                ["text"] = $"[{alert.SeverityBand}] {title} (Risk {alert.RiskScore:F0}) — {description}"
            }.ToJsonString(PayloadJsonOptions),

            AlertChannelTypes.Teams => new JsonObject
            {
                ["@type"] = "MessageCard",
                ["@context"] = "https://schema.org/extensions",
                ["summary"] = title,
                ["themeColor"] = alert.RiskScore >= 80 ? "D13438" : "FFAA44",
                ["title"] = $"[TUM-OpenSIEM] [{alert.SeverityBand}] {title}",
                ["text"] = $"{description}\n\nSource IP: {alert.ClientIp} | Risk: {alert.RiskScore:F0} | Rules: {string.Join(", ", rules)}"
            }.ToJsonString(PayloadJsonOptions),

            AlertChannelTypes.Discord => new JsonObject
            {
                ["content"] = $"**[{alert.SeverityBand}] {title}** (Risk {alert.RiskScore:F0})\n{description}"
            }.ToJsonString(PayloadJsonOptions),

            _ => new JsonObject
            {
                ["alertId"] = alert.AlertId,
                ["title"] = title,
                ["description"] = description,
                ["severityBand"] = alert.SeverityBand.ToString(),
                ["riskScore"] = alert.RiskScore,
                ["clientIp"] = alert.ClientIp,
                ["applicationName"] = alert.ApplicationName,
                ["standardAction"] = alert.StandardAction,
                ["matchedRules"] = new JsonArray(rules.Select(r => (JsonNode)JsonValue.Create(r)!).ToArray()),
                ["timestampUtc"] = alert.TimestampUtc
            }.ToJsonString(PayloadJsonOptions)
        };
    }

    private static string BuildEmailBody(
        AlertNotification alert,
        string title,
        string description,
        IReadOnlyList<string> rules)
    {
        return string.Join(Environment.NewLine,
            $"Alert ID: {alert.AlertId}",
            $"Severity: {alert.SeverityBand} (Risk Score: {alert.RiskScore:F0})",
            $"Title: {title}",
            $"Source IP: {alert.ClientIp}",
            $"Application: {alert.ApplicationName}",
            $"Matched Rules: {(rules.Count == 0 ? "none" : string.Join(", ", rules))}",
            $"Timestamp (UTC): {alert.TimestampUtc:O}",
            string.Empty,
            description);
    }

    private void RecordAudit(NotificationDeliveryAuditRecord record)
    {
        lock (_auditLock)
        {
            _deliveries.AddFirst(record);
            while (_deliveries.Count > MaxStoredDeliveries)
            {
                _deliveries.RemoveLast();
            }
        }
    }

    private async Task AppendWormAuditAsync(NotificationDeliveryAuditRecord record, CancellationToken cancellationToken)
    {
        if (_wormStorage == null)
        {
            return;
        }

        try
        {
            var entry = new TumLogEntry
            {
                TimestampUtc = record.DeliveredAtUtc,
                Category = LogCategory.AuditTrail,
                Severity = record.Succeeded ? "Information" : "Warning",
                EventName = "NOTIFICATION_DELIVERY",
                StandardAction = "NOTIFICATION_DELIVERY",
                ApplicationName = "TUM-OpenSIEM",
                Environment = "Production",
                PayloadSanitized = $"tenant={record.TenantId} channel={record.ChannelId} type={record.ChannelType} alert={record.AlertId} ok={record.Succeeded} attempts={record.AttemptCount} status={record.StatusCode?.ToString(CultureInfo.InvariantCulture) ?? "none"}"
            };

            await _wormStorage.AppendEntryAsync(entry, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to write WORM audit entry for notification delivery '{DeliveryId}'.", record.DeliveryId);
        }
    }
}

/// <summary>
/// <see cref="IAlertDispatcher"/> decorator forwarding alerts to <see cref="IExternalNotificationService"/>
/// configured channels in addition to the inner dispatcher pipeline.
/// </summary>
public sealed class ExternalNotificationDispatcher : IAlertDispatcher
{
    private readonly IAlertDispatcher _inner;
    private readonly IExternalNotificationService _notificationService;
    private readonly ITenantContext? _tenants;

    public ExternalNotificationDispatcher(
        IAlertDispatcher inner,
        IExternalNotificationService notificationService,
        ITenantContext? tenants = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _notificationService = notificationService ?? throw new ArgumentNullException(nameof(notificationService));
        _tenants = tenants;
    }

    public void RegisterChannel(AlertChannelConfig channel) => _inner.RegisterChannel(channel);

    public async Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alert);
        int innerDelivered = await _inner.DispatchAlertAsync(alert, cancellationToken).ConfigureAwait(false);
        string tenantId = _tenants?.TenantId ?? TenantIds.Default;
        int externalDelivered = await _notificationService.DispatchAsync(tenantId, alert, cancellationToken).ConfigureAwait(false);
        return innerDelivered + externalDelivered;
    }

    public void Dispose() => _inner.Dispose();

    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}

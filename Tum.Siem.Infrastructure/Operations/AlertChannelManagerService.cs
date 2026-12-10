// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Infrastructure.Serialization;
using System.Security.Cryptography;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Durable alert channel management service with atomic JSON persistence,
/// SSRF cloud-metadata blocking, webhook URL masking, and live HTTP test delivery.
/// </summary>
public sealed class AlertChannelManagerService : IAlertChannelManagerService
{
    public const string HttpClientName = "AlertChannelTester";
    private const string ChannelsFileName = "alert_channels.json";
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(15);

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private static readonly JsonSerializerOptions PayloadJsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private static readonly HashSet<string> BlockedMetadataHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        OutboundHttpSecurity.AwsIpv4ImdsAddress.ToString(),
        OutboundHttpSecurity.AwsEcsMetadataAddress.ToString(),
        "metadata.google.internal",
        "metadata.goog",
        OutboundHttpSecurity.AwsIpv6ImdsAddress.ToString()
    };

    private static readonly IPAddress[] BlockedMetadataIps =
    {
        OutboundHttpSecurity.AwsIpv4ImdsAddress,
        OutboundHttpSecurity.AwsEcsMetadataAddress,
        OutboundHttpSecurity.AwsIpv6ImdsAddress
    };

    internal sealed record PersistedAlertChannel
    {
        public string Id { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Type { get; set; } = AlertChannelTypes.Webhook;
        public string EndpointUrl { get; set; } = string.Empty;
        public bool Enabled { get; set; } = true;
        public int MinRiskScore { get; set; } = 70;
        public List<string> SeverityFilter { get; set; } = new();
        public List<string> RuleTagFilter { get; set; } = new();
        public string? SigningSecret { get; set; }
        public string? SmtpHost { get; set; }
        public int? SmtpPort { get; set; }
        public bool SmtpUseTls { get; set; } = true;
        public string? SmtpUsername { get; set; }
        public string? SmtpPassword { get; set; }
        public string? SmtpFromAddress { get; set; }
        public List<string> SmtpToAddresses { get; set; } = new();
        public DateTimeOffset CreatedAtUtc { get; init; }
        public DateTimeOffset UpdatedAtUtc { get; init; }
        public DateTimeOffset? LastTestedAtUtc { get; init; }
        public bool? LastTestSucceeded { get; init; }
    }

    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly HttpClient? _directHttpClient;
    private readonly ILogger<AlertChannelManagerService> _logger;
    private readonly string _channelsFilePath;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly ExternalNotificationOptions _notificationOptions;
    private readonly ISmtpDeliveryClient _smtpClient;
    private readonly object _channelsLock = new();
    private readonly List<PersistedAlertChannel> _channels = new();
    private bool _storeLoaded;

    [ActivatorUtilitiesConstructor]
    public AlertChannelManagerService(
        TumLogOptions tumLogOptions,
        IHttpClientFactory httpClientFactory,
        ILogger<AlertChannelManagerService>? logger = null,
        IControlPlaneStore? controlPlaneStore = null,
        IOptions<ExternalNotificationOptions>? notificationOptions = null,
        ISmtpDeliveryClient? smtpClient = null)
    {
        ArgumentNullException.ThrowIfNull(tumLogOptions);
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _logger = logger ?? NullLogger<AlertChannelManagerService>.Instance;
        _controlPlaneStore = controlPlaneStore;
        _notificationOptions = notificationOptions?.Value ?? new ExternalNotificationOptions();
        _smtpClient = smtpClient ?? new SystemNetSmtpDeliveryClient(_notificationOptions);
        _channelsFilePath = ResolveChannelsFilePath(tumLogOptions.StorageDirectory);

        if (_controlPlaneStore == null)
        {
            LoadChannelsFromDisk();
        }
    }

    public AlertChannelManagerService(
        TumLogOptions tumLogOptions,
        HttpClient httpClient,
        ILogger<AlertChannelManagerService>? logger = null,
        IControlPlaneStore? controlPlaneStore = null,
        IOptions<ExternalNotificationOptions>? notificationOptions = null,
        ISmtpDeliveryClient? smtpClient = null)
    {
        ArgumentNullException.ThrowIfNull(tumLogOptions);
        _directHttpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _logger = logger ?? NullLogger<AlertChannelManagerService>.Instance;
        _controlPlaneStore = controlPlaneStore;
        _notificationOptions = notificationOptions?.Value ?? new ExternalNotificationOptions();
        _smtpClient = smtpClient ?? new SystemNetSmtpDeliveryClient(_notificationOptions);
        _channelsFilePath = ResolveChannelsFilePath(tumLogOptions.StorageDirectory);

        if (_controlPlaneStore == null)
        {
            LoadChannelsFromDisk();
        }
    }

    public IReadOnlyList<DispatchableAlertChannel> GetEnabledDispatchChannels()
    {
        lock (_channelsLock)
        {
            EnsureStoreLoadedLocked();
            return _channels
                .Where(c => c.Enabled)
                .Select(c => new DispatchableAlertChannel
                {
                    Id = c.Id,
                    Name = c.Name,
                    Type = c.Type,
                    EndpointUrl = c.EndpointUrl,
                    MinRiskScore = c.MinRiskScore,
                    SeverityFilter = c.SeverityFilter,
                    RuleTagFilter = c.RuleTagFilter,
                    SigningSecret = c.SigningSecret,
                    SmtpHost = c.SmtpHost,
                    SmtpPort = c.SmtpPort,
                    SmtpUseTls = c.SmtpUseTls,
                    SmtpUsername = c.SmtpUsername,
                    SmtpPassword = c.SmtpPassword,
                    SmtpFromAddress = c.SmtpFromAddress,
                    SmtpToAddresses = c.SmtpToAddresses
                })
                .ToList();
        }
    }

    public IReadOnlyList<AlertChannelDto> GetChannels()
    {
        lock (_channelsLock)
        {
            EnsureStoreLoadedLocked();
            return _channels
                .OrderBy(c => c.CreatedAtUtc)
                .Select(ToDto)
                .ToList();
        }
    }

    public (AlertChannelDto? Channel, string? Error) CreateChannel(CreateAlertChannelRequest request)
    {
        if (request == null)
        {
            return (null, "Alert channel payload is required.");
        }

        string name = (request.Name ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(name) || name.Length > 128)
        {
            return (null, "Channel name is required and must be at most 128 characters.");
        }

        if (!AlertChannelTypes.TryNormalize(request.Type, out string canonicalType))
        {
            return (null, "Unsupported channel type. Allowed types: discord, slack, teams, webhook, email.");
        }

        string endpointUrl = (request.EndpointUrl ?? string.Empty).Trim();
        if (canonicalType == AlertChannelTypes.Email)
        {
            string? smtpErr = ValidateSmtpFields(
                request.SmtpHost,
                request.SmtpPort ?? 587,
                request.SmtpUseTls ?? true,
                request.SmtpFromAddress,
                request.SmtpToAddresses,
                _notificationOptions);
            if (smtpErr != null)
            {
                return (null, smtpErr);
            }

            if (string.IsNullOrWhiteSpace(endpointUrl))
            {
                endpointUrl = $"smtp://{request.SmtpHost!.Trim()}:{request.SmtpPort ?? 587}";
            }
        }
        else
        {
            string? urlError = ValidateEndpointUrl(endpointUrl, _notificationOptions);
            if (urlError != null)
            {
                return (null, urlError);
            }
        }

        if (!string.IsNullOrEmpty(request.SigningSecret) && request.SigningSecret.Trim().Length < 32)
        {
            return (null, "SigningSecret must be at least 32 characters for HMAC-SHA256 webhook signing.");
        }

        if (request.MinRiskScore < 0 || request.MinRiskScore > 100)
        {
            return (null, "MinRiskScore must be between 0 and 100.");
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var entity = new PersistedAlertChannel
        {
            Id = $"chn_{Guid.NewGuid():N}"[..16],
            Name = name,
            Type = canonicalType,
            EndpointUrl = endpointUrl,
            Enabled = request.Enabled,
            MinRiskScore = request.MinRiskScore,
            SeverityFilter = NormalizeList(request.SeverityFilter),
            RuleTagFilter = NormalizeList(request.RuleTagFilter),
            SigningSecret = string.IsNullOrWhiteSpace(request.SigningSecret) ? null : request.SigningSecret.Trim(),
            SmtpHost = string.IsNullOrWhiteSpace(request.SmtpHost) ? null : request.SmtpHost.Trim(),
            SmtpPort = canonicalType == AlertChannelTypes.Email ? (request.SmtpPort ?? 587) : null,
            SmtpUseTls = request.SmtpUseTls ?? true,
            SmtpUsername = string.IsNullOrWhiteSpace(request.SmtpUsername) ? null : request.SmtpUsername.Trim(),
            SmtpPassword = string.IsNullOrEmpty(request.SmtpPassword) ? null : request.SmtpPassword,
            SmtpFromAddress = string.IsNullOrWhiteSpace(request.SmtpFromAddress) ? null : request.SmtpFromAddress.Trim(),
            SmtpToAddresses = NormalizeList(request.SmtpToAddresses),
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };

        lock (_channelsLock)
        {
            EnsureStoreLoadedLocked();
            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertAlertChannel(ToStoreRecord(entity));
                _channels.Add(entity);
                PersistExtendedMetadataLocked(now);
            }
            else
            {
                _channels.Add(entity);
                PersistChannelsAtomicallyLocked();
            }
        }

        _logger.LogInformation("Created alert channel '{ChannelId}' ({ChannelType}) named '{ChannelName}'", LogText.Sanitize(entity.Id), LogText.Sanitize(entity.Type), LogText.Sanitize(entity.Name));
        return (ToDto(entity), null);
    }

    public (AlertChannelDto? Channel, string? Error) UpdateChannel(string id, UpdateAlertChannelRequest request)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return (null, "Alert channel id is required.");
        }

        if (request == null)
        {
            return (null, "Alert channel update payload is required.");
        }

        string? nextType = null;
        if (request.Type != null)
        {
            if (!AlertChannelTypes.TryNormalize(request.Type, out string normalizedType))
            {
                return (null, "Unsupported channel type. Allowed types: discord, slack, teams, webhook, email.");
            }

            nextType = normalizedType;
        }

        string? nextEndpointUrl = !string.IsNullOrWhiteSpace(request.EndpointUrl)
            ? request.EndpointUrl.Trim()
            : null;

        if (!string.IsNullOrEmpty(request.SigningSecret) && request.SigningSecret.Trim().Length < 32)
        {
            return (null, "SigningSecret must be at least 32 characters for HMAC-SHA256 webhook signing.");
        }

        if (request.MinRiskScore.HasValue && (request.MinRiskScore.Value < 0 || request.MinRiskScore.Value > 100))
        {
            return (null, "MinRiskScore must be between 0 and 100.");
        }

        if (request.Name != null)
        {
            string trimmedName = request.Name.Trim();
            if (string.IsNullOrWhiteSpace(trimmedName) || trimmedName.Length > 128)
            {
                return (null, "Channel name must be between 1 and 128 characters.");
            }
        }

        string trimmedId = id.Trim();
        lock (_channelsLock)
        {
            EnsureStoreLoadedLocked();
            int idx = _channels.FindIndex(c => string.Equals(c.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return (null, $"Alert channel '{trimmedId}' not found.");
            }

            var existing = _channels[idx];
            string effectiveType = nextType ?? existing.Type;
            string effectiveEndpoint = nextEndpointUrl ?? existing.EndpointUrl;
            if (effectiveType == AlertChannelTypes.Email)
            {
                string? nextHost = request.SmtpHost ?? existing.SmtpHost;
                int nextPort = request.SmtpPort ?? existing.SmtpPort ?? 587;
                bool nextUseTls = request.SmtpUseTls ?? existing.SmtpUseTls;
                string? smtpErr = ValidateSmtpFields(
                    nextHost,
                    nextPort,
                    nextUseTls,
                    request.SmtpFromAddress ?? existing.SmtpFromAddress,
                    request.SmtpToAddresses ?? existing.SmtpToAddresses,
                    _notificationOptions);
                if (smtpErr != null)
                {
                    return (null, smtpErr);
                }

                if (string.IsNullOrWhiteSpace(effectiveEndpoint) || !effectiveEndpoint.StartsWith("smtp://", StringComparison.OrdinalIgnoreCase))
                {
                    effectiveEndpoint = $"smtp://{nextHost!.Trim()}:{nextPort}";
                }
            }
            else
            {
                string? urlError = ValidateEndpointUrl(effectiveEndpoint, _notificationOptions);
                if (urlError != null)
                {
                    return (null, urlError);
                }
            }

            var updated = existing with
            {
                Name = request.Name != null ? request.Name.Trim() : existing.Name,
                Type = effectiveType,
                EndpointUrl = effectiveEndpoint,
                Enabled = request.Enabled ?? existing.Enabled,
                MinRiskScore = request.MinRiskScore ?? existing.MinRiskScore,
                SeverityFilter = request.SeverityFilter != null ? NormalizeList(request.SeverityFilter) : existing.SeverityFilter,
                RuleTagFilter = request.RuleTagFilter != null ? NormalizeList(request.RuleTagFilter) : existing.RuleTagFilter,
                SigningSecret = !string.IsNullOrEmpty(request.SigningSecret) ? request.SigningSecret.Trim() : existing.SigningSecret,
                SmtpHost = request.SmtpHost != null ? request.SmtpHost.Trim() : existing.SmtpHost,
                SmtpPort = request.SmtpPort ?? existing.SmtpPort,
                SmtpUseTls = request.SmtpUseTls ?? existing.SmtpUseTls,
                SmtpUsername = request.SmtpUsername != null ? request.SmtpUsername.Trim() : existing.SmtpUsername,
                SmtpPassword = !string.IsNullOrEmpty(request.SmtpPassword) ? request.SmtpPassword : existing.SmtpPassword,
                SmtpFromAddress = request.SmtpFromAddress != null ? request.SmtpFromAddress.Trim() : existing.SmtpFromAddress,
                SmtpToAddresses = request.SmtpToAddresses != null ? NormalizeList(request.SmtpToAddresses) : existing.SmtpToAddresses,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertAlertChannel(ToStoreRecord(updated));
                _channels[idx] = updated;
                PersistExtendedMetadataLocked(updated.UpdatedAtUtc);
            }
            else
            {
                _channels[idx] = updated;
                PersistChannelsAtomicallyLocked();
            }

            _logger.LogInformation("Updated alert channel '{ChannelId}' ({ChannelType})", LogText.Sanitize(updated.Id), LogText.Sanitize(updated.Type));
            return (ToDto(updated), null);
        }
    }

    public (bool Deleted, string? Error) DeleteChannel(string id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return (false, "Alert channel id is required.");
        }

        string trimmedId = id.Trim();
        lock (_channelsLock)
        {
            EnsureStoreLoadedLocked();
            int idx = _channels.FindIndex(c => string.Equals(c.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return (false, $"Alert channel '{trimmedId}' not found.");
            }

            var removed = _channels[idx];
            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.DeleteAlertChannel(removed.Id);
                _channels.RemoveAt(idx);
            }
            else
            {
                _channels.RemoveAt(idx);
                PersistChannelsAtomicallyLocked();
            }

            _logger.LogInformation("Deleted alert channel '{ChannelId}' ({ChannelName})", removed.Id, removed.Name);
            return (true, null);
        }
    }

    public async Task<(AlertChannelTestResponse? Result, string? Error)> TestChannelAsync(
        string id,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return (null, "Alert channel id is required.");
        }

        string trimmedId = id.Trim();
        PersistedAlertChannel? channel;
        lock (_channelsLock)
        {
            EnsureStoreLoadedLocked();
            channel = _channels.FirstOrDefault(c => string.Equals(c.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
        }

        if (channel == null)
        {
            return (null, $"Alert channel '{trimmedId}' not found.");
        }

        if (channel.Type == AlertChannelTypes.Email)
        {
            string? smtpErr = ValidateSmtpFields(
                channel.SmtpHost,
                channel.SmtpPort ?? 587,
                channel.SmtpUseTls,
                channel.SmtpFromAddress,
                channel.SmtpToAddresses,
                _notificationOptions);
            if (smtpErr != null)
            {
                DateTimeOffset blockedAt = DateTimeOffset.UtcNow;
                RecordTestResult(channel.Id, blockedAt, succeeded: false);
                return (new AlertChannelTestResponse
                {
                    Success = false,
                    StatusCode = null,
                    LatencyMs = 0,
                    Message = smtpErr,
                    TestedAtUtc = blockedAt
                }, null);
            }

            using var smtpTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            smtpTimeoutCts.CancelAfter(TestTimeout);
            var smtpSw = Stopwatch.StartNew();
            try
            {
                await _smtpClient.SendAsync(
                    channel.SmtpHost!,
                    channel.SmtpPort ?? 587,
                    channel.SmtpUseTls,
                    channel.SmtpUsername,
                    channel.SmtpPassword,
                    channel.SmtpFromAddress!,
                    channel.SmtpToAddresses,
                    $"[TUM-OpenSIEM] Test alert notification for '{channel.Name}'",
                    $"Live SMTP connectivity test from TUM-OpenSIEM at {DateTimeOffset.UtcNow:O}.",
                    smtpTimeoutCts.Token).ConfigureAwait(false);
                smtpSw.Stop();

                DateTimeOffset testedAt = DateTimeOffset.UtcNow;
                RecordTestResult(channel.Id, testedAt, succeeded: true);
                return (new AlertChannelTestResponse
                {
                    Success = true,
                    StatusCode = 250,
                    LatencyMs = smtpSw.ElapsedMilliseconds,
                    Message = "Test SMTP notification delivered successfully.",
                    TestedAtUtc = testedAt
                }, null);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                smtpSw.Stop();
                DateTimeOffset testedAt = DateTimeOffset.UtcNow;
                RecordTestResult(channel.Id, testedAt, succeeded: false);
                return (new AlertChannelTestResponse
                {
                    Success = false,
                    StatusCode = null,
                    LatencyMs = smtpSw.ElapsedMilliseconds,
                    Message = $"SMTP test timed out after {(int)TestTimeout.TotalSeconds} seconds.",
                    TestedAtUtc = testedAt
                }, null);
            }
            catch (Exception ex)
            {
                smtpSw.Stop();
                DateTimeOffset testedAt = DateTimeOffset.UtcNow;
                RecordTestResult(channel.Id, testedAt, succeeded: false);
                return (new AlertChannelTestResponse
                {
                    Success = false,
                    StatusCode = null,
                    LatencyMs = smtpSw.ElapsedMilliseconds,
                    Message = $"SMTP delivery failed: {ex.Message}",
                    TestedAtUtc = testedAt
                }, null);
            }
        }

        string? ssrfError = ValidateEndpointUrl(channel.EndpointUrl, _notificationOptions);
        if (ssrfError != null)
        {
            DateTimeOffset blockedAt = DateTimeOffset.UtcNow;
            RecordTestResult(channel.Id, blockedAt, succeeded: false);
            return (new AlertChannelTestResponse
            {
                Success = false,
                StatusCode = null,
                LatencyMs = 0,
                Message = ssrfError,
                TestedAtUtc = blockedAt
            }, null);
        }

        DateTimeOffset dispatchUtc = DateTimeOffset.UtcNow;
        string payloadJson = BuildTestPayload(channel, dispatchUtc);

        using var request = new HttpRequestMessage(HttpMethod.Post, channel.EndpointUrl)
        {
            Content = new StringContent(payloadJson, Encoding.UTF8, "application/json")
        };

        if (!string.IsNullOrEmpty(channel.SigningSecret))
        {
            long ts = dispatchUtc.ToUnixTimeSeconds();
            string deliveryId = Guid.NewGuid().ToString("N");
            request.Headers.TryAddWithoutValidation("X-Tum-Timestamp", ts.ToString(System.Globalization.CultureInfo.InvariantCulture));
            request.Headers.TryAddWithoutValidation("X-Tum-Delivery", deliveryId);
            request.Headers.TryAddWithoutValidation("Idempotency-Key", deliveryId);
            request.Headers.TryAddWithoutValidation("X-Tum-Signature", SignHmacSha256(channel.SigningSecret, ts, payloadJson));
        }

        var client = _directHttpClient ?? _httpClientFactory!.CreateClient(HttpClientName);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TestTimeout);

        var sw = Stopwatch.StartNew();
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                .ConfigureAwait(false);
            sw.Stop();

            DateTimeOffset testedAt = DateTimeOffset.UtcNow;
            int statusCode = (int)response.StatusCode;
            bool ok = response.IsSuccessStatusCode;
            string message = ok
                ? $"Test notification delivered successfully (HTTP {statusCode})."
                : $"Webhook endpoint returned failure HTTP {statusCode} ({response.ReasonPhrase ?? "Error"}).";

            RecordTestResult(channel.Id, testedAt, succeeded: ok);

            return (new AlertChannelTestResponse
            {
                Success = ok,
                StatusCode = statusCode,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = message,
                TestedAtUtc = testedAt
            }, null);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            DateTimeOffset testedAt = DateTimeOffset.UtcNow;
            RecordTestResult(channel.Id, testedAt, succeeded: false);
            return (new AlertChannelTestResponse
            {
                Success = false,
                StatusCode = null,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = $"Webhook test timed out after {(int)TestTimeout.TotalSeconds} seconds.",
                TestedAtUtc = testedAt
            }, null);
        }
        catch (HttpRequestException ex)
        {
            sw.Stop();
            DateTimeOffset testedAt = DateTimeOffset.UtcNow;
            RecordTestResult(channel.Id, testedAt, succeeded: false);
            return (new AlertChannelTestResponse
            {
                Success = false,
                StatusCode = null,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = $"Webhook delivery failed: {ex.Message}",
                TestedAtUtc = testedAt
            }, null);
        }
    }

    internal static string? ValidateEndpointUrl(string endpointUrl, ExternalNotificationOptions? options = null)
    {
        if (string.IsNullOrWhiteSpace(endpointUrl))
        {
            return "EndpointUrl is required.";
        }

        if (!Uri.TryCreate(endpointUrl, UriKind.Absolute, out var uri))
        {
            return $"EndpointUrl '{endpointUrl}' is not a valid absolute URI.";
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return $"EndpointUrl scheme '{uri.Scheme}' is not allowed. Only http and https are permitted.";
        }

        string host = uri.DnsSafeHost.Trim().TrimEnd('.');
        if (string.IsNullOrWhiteSpace(host))
        {
            return "EndpointUrl must specify a valid hostname or IP address.";
        }

        if (IsBlockedMetadataHost(host))
        {
            return $"EndpointUrl host '{host}' is blocked by SSRF cloud metadata protection.";
        }

        bool blockPrivate = options?.BlockPrivateIps ?? true;
        bool isAllowlisted = OutboundHttpSecurity.IsHostAllowlisted(host, options?.AllowedHosts);
        if (blockPrivate && !isAllowlisted)
        {
            if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
                (IPAddress.TryParse(host, out var ip) && OutboundHttpSecurity.IsPrivateOrLoopbackAddress(ip)))
            {
                return $"EndpointUrl host '{host}' is blocked by SSRF private-IP protection (add host to Notification:AllowedHosts to allow).";
            }
        }

        if (options?.AllowedHosts is { Count: > 0 } && !isAllowlisted)
        {
            return $"EndpointUrl host '{host}' is not in the configured Notification:AllowedHosts SSRF allowlist.";
        }

        return null;
    }

    internal static bool IsBlockedMetadataHost(string host)
    {
        if (BlockedMetadataHosts.Contains(host))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            foreach (var blocked in BlockedMetadataIps)
            {
                if (ip.Equals(blocked))
                {
                    return true;
                }
            }

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] bytes = ip.GetAddressBytes();
                // Block IPv4 link-local cloud metadata range 169.254.0.0/16
                if (bytes[0] == 169 && bytes[1] == 254)
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static string MaskEndpointUrl(string endpointUrl)
    {
        if (string.IsNullOrWhiteSpace(endpointUrl))
        {
            return string.Empty;
        }

        string trimmed = endpointUrl.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return "***";
        }

        string authority = uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        string pathAndQuery = uri.PathAndQuery ?? string.Empty;

        if (pathAndQuery.Length <= 8)
        {
            return $"{uri.Scheme}://{authority}/...";
        }

        string suffix = trimmed.Length >= 6 ? trimmed[^6..] : string.Empty;
        return $"{uri.Scheme}://{authority}/...{suffix}";
    }

    private static string BuildTestPayload(PersistedAlertChannel channel, DateTimeOffset timestampUtc)
    {
        return channel.Type switch
        {
            AlertChannelTypes.Discord => new JsonObject
            {
                ["content"] = $"[TUM-OpenSIEM] Test alert notification for channel '{channel.Name}' ({timestampUtc:O})."
            }.ToJsonString(PayloadJsonOptions),

            AlertChannelTypes.Slack => new JsonObject
            {
                ["text"] = $"[TUM-OpenSIEM] Test alert notification for channel '{channel.Name}' ({timestampUtc:O})."
            }.ToJsonString(PayloadJsonOptions),

            AlertChannelTypes.Teams => new JsonObject
            {
                ["@type"] = "MessageCard",
                ["@context"] = "https://schema.org/extensions",
                ["summary"] = "TUM-OpenSIEM Test Alert",
                ["themeColor"] = "0076D7",
                ["title"] = $"[TUM-OpenSIEM] Test Alert ({channel.Name})",
                ["text"] = $"Test notification delivered at {timestampUtc:O}."
            }.ToJsonString(PayloadJsonOptions),

            _ => new JsonObject
            {
                ["source"] = "TUM-OpenSIEM",
                ["type"] = "TEST",
                ["channelId"] = channel.Id,
                ["channelName"] = channel.Name,
                ["timestampUtc"] = timestampUtc
            }.ToJsonString(PayloadJsonOptions)
        };
    }

    private void RecordTestResult(string id, DateTimeOffset testedAtUtc, bool succeeded)
    {
        lock (_channelsLock)
        {
            EnsureStoreLoadedLocked();
            int idx = _channels.FindIndex(c => string.Equals(c.Id, id, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return;
            }

            var updated = _channels[idx] with
            {
                LastTestedAtUtc = testedAtUtc,
                LastTestSucceeded = succeeded
            };

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertAlertChannel(ToStoreRecord(updated));
                _channels[idx] = updated;
                PersistExtendedMetadataLocked(updated.UpdatedAtUtc);
            }
            else
            {
                _channels[idx] = updated;
                PersistChannelsAtomicallyLocked();
            }
        }
    }

    private void EnsureStoreLoadedLocked()
    {
        if (_controlPlaneStore == null || _storeLoaded)
        {
            return;
        }

        var loaded = _controlPlaneStore.LoadAlertChannels();
        Dictionary<string, PersistedAlertChannel>? extById = null;
        var extSetting = _controlPlaneStore.LoadSettingJson("alert_channels_ext_v1");
        if (extSetting != null && !string.IsNullOrWhiteSpace(extSetting.SettingValueJson))
        {
            try
            {
                var extList = AotJson.Deserialize<List<PersistedAlertChannel>>(extSetting.SettingValueJson, IndentedJsonOptions);
                if (extList != null)
                {
                    extById = extList.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to deserialize extended alert channel metadata from control-plane store.");
            }
        }

        _channels.Clear();
        foreach (var item in loaded)
        {
            if (string.IsNullOrWhiteSpace(item.ChannelId) ||
                string.IsNullOrWhiteSpace(item.Name) ||
                !AlertChannelTypes.TryNormalize(item.ChannelType, out string normalizedType))
            {
                continue;
            }

            PersistedAlertChannel? ext = null;
            extById?.TryGetValue(item.ChannelId.Trim(), out ext);

            _channels.Add(new PersistedAlertChannel
            {
                Id = item.ChannelId.Trim(),
                Name = item.Name.Trim(),
                Type = normalizedType,
                EndpointUrl = (item.EndpointUrl ?? string.Empty).Trim(),
                Enabled = item.Enabled,
                MinRiskScore = Math.Clamp(item.MinRiskScore, 0, 100),
                SeverityFilter = ext?.SeverityFilter ?? new List<string>(),
                RuleTagFilter = ext?.RuleTagFilter ?? new List<string>(),
                SigningSecret = ext?.SigningSecret,
                SmtpHost = ext?.SmtpHost,
                SmtpPort = ext?.SmtpPort,
                SmtpUseTls = ext?.SmtpUseTls ?? true,
                SmtpUsername = ext?.SmtpUsername,
                SmtpPassword = ext?.SmtpPassword,
                SmtpFromAddress = ext?.SmtpFromAddress,
                SmtpToAddresses = ext?.SmtpToAddresses ?? new List<string>(),
                CreatedAtUtc = item.CreatedAtUtc,
                UpdatedAtUtc = item.UpdatedAtUtc,
                LastTestedAtUtc = item.LastTestedAtUtc,
                LastTestSucceeded = item.LastTestSucceeded
            });
        }

        _storeLoaded = true;
    }

    private void PersistExtendedMetadataLocked(DateTimeOffset now)
    {
        if (_controlPlaneStore == null)
        {
            return;
        }

        string json = AotJson.Serialize(_channels, IndentedJsonOptions);
        _controlPlaneStore.UpsertSettingJson("alert_channels_ext_v1", json, "system", now);
    }

    private static ControlPlaneAlertChannelRecord ToStoreRecord(PersistedAlertChannel entity) => new()
    {
        ChannelId = entity.Id,
        Name = entity.Name,
        ChannelType = entity.Type,
        EndpointUrl = entity.EndpointUrl,
        Enabled = entity.Enabled,
        MinRiskScore = entity.MinRiskScore,
        CreatedAtUtc = entity.CreatedAtUtc,
        UpdatedAtUtc = entity.UpdatedAtUtc,
        LastTestedAtUtc = entity.LastTestedAtUtc,
        LastTestSucceeded = entity.LastTestSucceeded
    };

    private static AlertChannelDto ToDto(PersistedAlertChannel entity) => new()
    {
        Id = entity.Id,
        Name = entity.Name,
        Type = entity.Type,
        EndpointUrlMasked = MaskEndpointUrl(entity.EndpointUrl),
        Enabled = entity.Enabled,
        MinRiskScore = entity.MinRiskScore,
        SeverityFilter = entity.SeverityFilter,
        RuleTagFilter = entity.RuleTagFilter,
        HasSigningSecret = !string.IsNullOrEmpty(entity.SigningSecret),
        SmtpHost = entity.SmtpHost,
        SmtpPort = entity.SmtpPort,
        SmtpUseTls = entity.SmtpUseTls,
        SmtpFromAddress = entity.SmtpFromAddress,
        SmtpToAddresses = entity.SmtpToAddresses,
        CreatedAtUtc = entity.CreatedAtUtc,
        UpdatedAtUtc = entity.UpdatedAtUtc,
        LastTestedAtUtc = entity.LastTestedAtUtc,
        LastTestSucceeded = entity.LastTestSucceeded
    };

    internal static string SignHmacSha256(string key, long timestamp, string body)
        => "sha256=" + Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes($"{timestamp}.{body}"))).ToLowerInvariant();

    private static List<string> NormalizeList(IReadOnlyList<string>? values)
    {
        if (values == null || values.Count == 0)
        {
            return new List<string>();
        }

        return values
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal static string? ValidateSmtpFields(
        string? host,
        int port,
        bool useTls,
        string? fromAddress,
        IReadOnlyList<string>? toAddresses,
        ExternalNotificationOptions? options = null)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return "SmtpHost is required for email channels.";
        }

        string trimmedHost = host.Trim().TrimEnd('.');
        if (IsBlockedMetadataHost(trimmedHost))
        {
            return $"SmtpHost '{trimmedHost}' is blocked by SSRF cloud metadata protection.";
        }

        bool blockPrivate = options?.BlockPrivateIps ?? true;
        bool isAllowlisted = OutboundHttpSecurity.IsHostAllowlisted(trimmedHost, options?.AllowedHosts);
        if (blockPrivate && !isAllowlisted)
        {
            if (string.Equals(trimmedHost, "localhost", StringComparison.OrdinalIgnoreCase) ||
                (IPAddress.TryParse(trimmedHost, out var ip) && OutboundHttpSecurity.IsPrivateOrLoopbackAddress(ip)))
            {
                return $"SmtpHost '{trimmedHost}' is blocked by SSRF private-IP protection (add host to Notification:AllowedHosts to allow).";
            }
        }

        if (options?.AllowedHosts is { Count: > 0 } && !isAllowlisted)
        {
            return $"SmtpHost '{trimmedHost}' is not in the configured Notification:AllowedHosts SSRF allowlist.";
        }

        if (!useTls)
        {
            return "SMTP delivery requires TLS (SmtpUseTls = true).";
        }

        if (port is < 1 or > 65535)
        {
            return "SmtpPort must be between 1 and 65535.";
        }

        if (string.IsNullOrWhiteSpace(fromAddress) || !fromAddress.Contains('@'))
        {
            return "Valid SmtpFromAddress is required for email channels.";
        }

        if (toAddresses == null || !toAddresses.Any(a => !string.IsNullOrWhiteSpace(a) && a.Contains('@')))
        {
            return "At least one valid SmtpToAddresses recipient is required for email channels.";
        }

        return null;
    }

    private static string ResolveChannelsFilePath(string? storageDirectory)
    {
        string rawDir = string.IsNullOrWhiteSpace(storageDirectory) ? "tum_logs" : storageDirectory.Trim();
        string fullDir = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        return Path.Combine(fullDir, ChannelsFileName);
    }

    private void LoadChannelsFromDisk()
    {
        if (!File.Exists(_channelsFilePath))
        {
            return;
        }

        try
        {
            string json = File.ReadAllText(_channelsFilePath, Encoding.UTF8);
            var persisted = AotJson.Deserialize<List<PersistedAlertChannel>>(json, IndentedJsonOptions);
            if (persisted == null)
            {
                return;
            }

            lock (_channelsLock)
            {
                _channels.Clear();
                foreach (var item in persisted)
                {
                    if (string.IsNullOrWhiteSpace(item.Id) ||
                        string.IsNullOrWhiteSpace(item.Name) ||
                        !AlertChannelTypes.TryNormalize(item.Type, out string normalizedType))
                    {
                        continue;
                    }

                    _channels.Add(item with
                    {
                        Id = item.Id.Trim(),
                        Name = item.Name.Trim(),
                        Type = normalizedType,
                        EndpointUrl = (item.EndpointUrl ?? string.Empty).Trim(),
                        MinRiskScore = Math.Clamp(item.MinRiskScore, 0, 100)
                    });
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load persisted alert channels from {Path}.", _channelsFilePath);
        }
    }

    private void PersistChannelsAtomicallyLocked()
    {
        string? dir = Path.GetDirectoryName(_channelsFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_channelsFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(AotJson.Serialize(_channels, IndentedJsonOptions));
            using (var fs = new FileStream(
                       tempPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 4096,
                       options: FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, _channelsFilePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }
}

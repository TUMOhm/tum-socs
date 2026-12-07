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
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Infrastructure.Serialization;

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
    private readonly object _channelsLock = new();
    private readonly List<PersistedAlertChannel> _channels = new();
    private bool _storeLoaded;

    [ActivatorUtilitiesConstructor]
    public AlertChannelManagerService(
        TumLogOptions tumLogOptions,
        IHttpClientFactory httpClientFactory,
        ILogger<AlertChannelManagerService>? logger = null,
        IControlPlaneStore? controlPlaneStore = null)
    {
        ArgumentNullException.ThrowIfNull(tumLogOptions);
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _logger = logger ?? NullLogger<AlertChannelManagerService>.Instance;
        _controlPlaneStore = controlPlaneStore;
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
        IControlPlaneStore? controlPlaneStore = null)
    {
        ArgumentNullException.ThrowIfNull(tumLogOptions);
        _directHttpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _logger = logger ?? NullLogger<AlertChannelManagerService>.Instance;
        _controlPlaneStore = controlPlaneStore;
        _channelsFilePath = ResolveChannelsFilePath(tumLogOptions.StorageDirectory);

        if (_controlPlaneStore == null)
        {
            LoadChannelsFromDisk();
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
            return (null, "Unsupported channel type. Allowed types: discord, slack, webhook.");
        }

        string endpointUrl = (request.EndpointUrl ?? string.Empty).Trim();
        string? urlError = ValidateEndpointUrl(endpointUrl);
        if (urlError != null)
        {
            return (null, urlError);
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
                return (null, "Unsupported channel type. Allowed types: discord, slack, webhook.");
            }

            nextType = normalizedType;
        }

        string? nextEndpointUrl = null;
        if (!string.IsNullOrWhiteSpace(request.EndpointUrl))
        {
            string candidateUrl = request.EndpointUrl.Trim();
            string? urlError = ValidateEndpointUrl(candidateUrl);
            if (urlError != null)
            {
                return (null, urlError);
            }

            nextEndpointUrl = candidateUrl;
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
            var updated = existing with
            {
                Name = request.Name != null ? request.Name.Trim() : existing.Name,
                Type = nextType ?? existing.Type,
                EndpointUrl = nextEndpointUrl ?? existing.EndpointUrl,
                Enabled = request.Enabled ?? existing.Enabled,
                MinRiskScore = request.MinRiskScore ?? existing.MinRiskScore,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertAlertChannel(ToStoreRecord(updated));
                _channels[idx] = updated;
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

        string? ssrfError = ValidateEndpointUrl(channel.EndpointUrl);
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

    internal static string? ValidateEndpointUrl(string endpointUrl)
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
        _channels.Clear();
        foreach (var item in loaded)
        {
            if (string.IsNullOrWhiteSpace(item.ChannelId) ||
                string.IsNullOrWhiteSpace(item.Name) ||
                !AlertChannelTypes.TryNormalize(item.ChannelType, out string normalizedType))
            {
                continue;
            }

            _channels.Add(new PersistedAlertChannel
            {
                Id = item.ChannelId.Trim(),
                Name = item.Name.Trim(),
                Type = normalizedType,
                EndpointUrl = (item.EndpointUrl ?? string.Empty).Trim(),
                Enabled = item.Enabled,
                MinRiskScore = Math.Clamp(item.MinRiskScore, 0, 100),
                CreatedAtUtc = item.CreatedAtUtc,
                UpdatedAtUtc = item.UpdatedAtUtc,
                LastTestedAtUtc = item.LastTestedAtUtc,
                LastTestSucceeded = item.LastTestSucceeded
            });
        }

        _storeLoaded = true;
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
        CreatedAtUtc = entity.CreatedAtUtc,
        UpdatedAtUtc = entity.UpdatedAtUtc,
        LastTestedAtUtc = entity.LastTestedAtUtc,
        LastTestSucceeded = entity.LastTestSucceeded
    };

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

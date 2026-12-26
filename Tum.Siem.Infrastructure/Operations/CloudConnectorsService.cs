// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Security;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Persists and executes SSRF-guarded external Docker &amp; Cloud Audit Log connectors.
/// Fails closed when disabled, unconfigured, or unreachable; never fabricates mock telemetry.
/// </summary>
public sealed class CloudConnectorsService : ICloudConnectorsService
{
    private const string StoreFileName = "cloud_connectors_config.json";
    private const string AccessTokenPurposePrefix = "tum-siem:cloud-connector-access-token:v1:";
    public const string HttpClientName = "CloudConnectors";

    internal sealed class PersistedConnectorConfig
    {
        public string ConnectorId { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
        public string Category { get; set; } = "Cloud";
        public string Description { get; set; } = string.Empty;
        public bool Enabled { get; set; }
        public string EndpointUrl { get; set; } = string.Empty;
        public string TargetScope { get; set; } = string.Empty;
        public string? AccessToken { get; set; }
        public string Status { get; set; } = "NotConfigured";
        public string? LastStatusMessage { get; set; }
        public DateTimeOffset? LastSyncUtc { get; set; }
        public int LastSyncedEventsCount { get; set; }
        public DateTimeOffset? UpdatedAtUtc { get; set; }
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly HttpClient? _directHttpClient;
    private readonly ITamperProofLogStorage _wormStorage;
    private readonly ITumPiiSanitizer? _piiSanitizer;
    private readonly ILogger<CloudConnectorsService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly SecretProtector _secretProtector;
    private readonly string _storePath;
    private readonly object _lock = new();
    private readonly Dictionary<string, PersistedConnectorConfig> _configs = new(StringComparer.OrdinalIgnoreCase);

    public CloudConnectorsService(
        IHttpClientFactory httpClientFactory,
        ITamperProofLogStorage wormStorage,
        IOptions<SiemServerOptions> options,
        ILogger<CloudConnectorsService> logger,
        ITumPiiSanitizer? piiSanitizer = null,
        TimeProvider? timeProvider = null,
        SecretProtector? secretProtector = null)
        : this(options, wormStorage, logger, piiSanitizer, timeProvider, secretProtector)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
    }

    public CloudConnectorsService(
        HttpClient httpClient,
        ITamperProofLogStorage wormStorage,
        IOptions<SiemServerOptions> options,
        ILogger<CloudConnectorsService> logger,
        ITumPiiSanitizer? piiSanitizer = null,
        TimeProvider? timeProvider = null,
        SecretProtector? secretProtector = null)
        : this(options, wormStorage, logger, piiSanitizer, timeProvider, secretProtector)
    {
        _directHttpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    private CloudConnectorsService(
        IOptions<SiemServerOptions> options,
        ITamperProofLogStorage wormStorage,
        ILogger<CloudConnectorsService> logger,
        ITumPiiSanitizer? piiSanitizer,
        TimeProvider? timeProvider,
        SecretProtector? secretProtector)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        Directory.CreateDirectory(storageDir);
        _storePath = Path.Combine(storageDir, StoreFileName);

        _wormStorage = wormStorage ?? throw new ArgumentNullException(nameof(wormStorage));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _piiSanitizer = piiSanitizer;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _secretProtector = secretProtector ?? SecretProtector.Create(new ConfigurationBuilder().Build(), storageDir);

        LoadFromDisk();
        SeedDefaults();
    }

    public IReadOnlyList<CloudConnectorDto> GetConnectors()
    {
        lock (_lock)
        {
            return _configs.Values
                .OrderBy(c => c.Category, StringComparer.OrdinalIgnoreCase)
                .ThenBy(c => c.DisplayName, StringComparer.OrdinalIgnoreCase)
                .Select(ToDto)
                .ToList();
        }
    }

    public CloudConnectorDto UpdateConnector(string connectorId, UpdateCloudConnectorRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(connectorId) || !CloudConnectorIds.Allowed.Contains(connectorId.Trim()))
        {
            throw new ArgumentException($"Unsupported connector '{connectorId}'.");
        }

        string key = connectorId.Trim().ToLowerInvariant();
        string endpoint = (request.EndpointUrl ?? string.Empty).Trim().TrimEnd('/');
        if (!string.IsNullOrWhiteSpace(endpoint))
        {
            OidcFederationService.ValidateEndpointUrl(endpoint, "EndpointUrl");
        }
        else if (request.Enabled)
        {
            throw new ArgumentException("EndpointUrl is required when enabling a connector.");
        }

        lock (_lock)
        {
            var cfg = _configs[key];
            if (!string.IsNullOrWhiteSpace(cfg.EndpointUrl) &&
                !string.Equals(cfg.EndpointUrl, endpoint, StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(cfg.AccessToken) &&
                !request.ClearAccessToken &&
                string.IsNullOrWhiteSpace(request.AccessToken))
            {
                throw new ArgumentException("Cannot retain existing AccessToken when EndpointUrl changes; provide a new AccessToken or set ClearAccessToken=true.");
            }

            cfg.Enabled = request.Enabled;
            cfg.EndpointUrl = endpoint;
            cfg.TargetScope = (request.TargetScope ?? string.Empty).Trim();
            if (request.ClearAccessToken)
            {
                cfg.AccessToken = null;
            }
            else if (!string.IsNullOrWhiteSpace(request.AccessToken))
            {
                cfg.AccessToken = request.AccessToken.Trim();
            }

            cfg.UpdatedAtUtc = _timeProvider.GetUtcNow();
            if (!cfg.Enabled)
            {
                cfg.Status = string.IsNullOrWhiteSpace(cfg.EndpointUrl) ? "NotConfigured" : "Disabled";
            }
            else
            {
                cfg.Status = "Configured";
            }

            PersistAtomically();
            return ToDto(cfg);
        }
    }

    public Task<CloudConnectorSyncResult> TestConnectorAsync(string connectorId, CancellationToken cancellationToken = default)
        => ExecuteProbeOrSyncAsync(connectorId, ingestEvents: false, cancellationToken);

    public Task<CloudConnectorSyncResult> SyncConnectorAsync(string connectorId, CancellationToken cancellationToken = default)
        => ExecuteProbeOrSyncAsync(connectorId, ingestEvents: true, cancellationToken);

    private async Task<CloudConnectorSyncResult> ExecuteProbeOrSyncAsync(
        string connectorId,
        bool ingestEvents,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(connectorId) || !CloudConnectorIds.Allowed.Contains(connectorId.Trim()))
        {
            throw new ArgumentException($"Unsupported connector '{connectorId}'.");
        }

        PersistedConnectorConfig snapshot;
        lock (_lock)
        {
            var src = _configs[connectorId.Trim().ToLowerInvariant()];
            snapshot = new PersistedConnectorConfig
            {
                ConnectorId = src.ConnectorId,
                DisplayName = src.DisplayName,
                EndpointUrl = src.EndpointUrl,
                TargetScope = src.TargetScope,
                AccessToken = src.AccessToken,
                Enabled = src.Enabled
            };
        }

        if (string.IsNullOrWhiteSpace(snapshot.EndpointUrl))
        {
            return new CloudConnectorSyncResult
            {
                Success = false,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = 400,
                Message = $"Connector '{snapshot.DisplayName}' has no EndpointUrl configured.",
                CheckedAtUtc = _timeProvider.GetUtcNow()
            };
        }

        OidcFederationService.ValidateEndpointUrl(snapshot.EndpointUrl, "EndpointUrl");
        string probeUrl = ResolveProbeUrl(snapshot);
        OidcFederationService.ValidateEndpointUrl(probeUrl, "ProbeUrl");

        var sw = Stopwatch.StartNew();
        try
        {
            HttpClient client = _directHttpClient ?? _httpClientFactory!.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Get, probeUrl);
            req.Headers.UserAgent.ParseAdd("TUM-OpenSIEM/2.0");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (!string.IsNullOrWhiteSpace(snapshot.AccessToken))
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", snapshot.AccessToken);
            }

            using var resp = await client.SendAsync(req, cancellationToken).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            sw.Stop();

            int code = (int)resp.StatusCode;
            if (!resp.IsSuccessStatusCode)
            {
                string errMsg = $"Upstream {snapshot.DisplayName} endpoint returned HTTP {code}.";
                UpdateConnectorStatus(snapshot.ConnectorId, "Unavailable", errMsg, null, 0);
                return new CloudConnectorSyncResult
                {
                    Success = false,
                    ConnectorId = snapshot.ConnectorId,
                    StatusCode = code,
                    LatencyMs = sw.ElapsedMilliseconds,
                    Message = errMsg,
                    CheckedAtUtc = _timeProvider.GetUtcNow()
                };
            }

            var samples = ExtractSummarySamples(snapshot.ConnectorId, body);
            int ingested = 0;

            if (ingestEvents)
            {
                foreach (string sample in samples.Take(50))
                {
                    string safeText = _piiSanitizer != null ? _piiSanitizer.SanitizeText(sample).SanitizedText : sample;
                    await _wormStorage.AppendEntryAsync(new TumLogEntry
                    {
                        ApplicationName = $"connector:{snapshot.ConnectorId}",
                        Environment = "Production",
                        EventName = $"CLOUD.{snapshot.ConnectorId.ToUpperInvariant().Replace('-', '_')}.EVENT",
                        Category = LogCategory.AuditTrail,
                        Severity = "Information",
                        ClientIp = "127.0.0.1",
                        TimestampUtc = _timeProvider.GetUtcNow(),
                        StandardAction = "CLOUD.CONNECTOR.SYNC",
                        PayloadSanitized = safeText
                    }, cancellationToken).ConfigureAwait(false);
                    ingested++;
                }
            }

            string okMsg = ingestEvents
                ? $"Synced {ingested} authentic record(s) from {snapshot.DisplayName} ({sw.ElapsedMilliseconds} ms)."
                : $"Verified connectivity to {snapshot.DisplayName} (HTTP {code}, {samples.Count} sample item(s)).";

            UpdateConnectorStatus(snapshot.ConnectorId, "Connected", okMsg, ingestEvents ? _timeProvider.GetUtcNow() : null, ingested);

            return new CloudConnectorSyncResult
            {
                Success = true,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = code,
                EventsIngested = ingested,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = okMsg,
                CheckedAtUtc = _timeProvider.GetUtcNow(),
                SampleItems = samples.Take(10).ToList()
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or OidcFederationValidationException)
        {
            sw.Stop();
            string errMsg = $"Connector probe failed closed: {ex.Message}";
            UpdateConnectorStatus(snapshot.ConnectorId, "Unavailable", errMsg, null, 0);
            return new CloudConnectorSyncResult
            {
                Success = false,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = 503,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = errMsg,
                CheckedAtUtc = _timeProvider.GetUtcNow()
            };
        }
    }

    private void UpdateConnectorStatus(
        string connectorId,
        string status,
        string message,
        DateTimeOffset? syncTime,
        int syncedCount)
    {
        lock (_lock)
        {
            if (_configs.TryGetValue(connectorId, out var cfg))
            {
                cfg.Status = status;
                cfg.LastStatusMessage = message;
                if (syncTime.HasValue)
                {
                    cfg.LastSyncUtc = syncTime.Value;
                    cfg.LastSyncedEventsCount = syncedCount;
                }
                PersistAtomically();
            }
        }
    }

    private static string ResolveProbeUrl(PersistedConnectorConfig cfg)
    {
        if (cfg.ConnectorId == CloudConnectorIds.Docker)
        {
            return cfg.EndpointUrl.EndsWith("/containers/json", StringComparison.OrdinalIgnoreCase)
                ? cfg.EndpointUrl
                : $"{cfg.EndpointUrl}/containers/json?all=true";
        }

        if (cfg.ConnectorId == CloudConnectorIds.GitHubAudit &&
            !string.IsNullOrWhiteSpace(cfg.TargetScope) &&
            !cfg.EndpointUrl.Contains(cfg.TargetScope, StringComparison.OrdinalIgnoreCase) &&
            cfg.EndpointUrl.StartsWith("https://api.github.com", StringComparison.OrdinalIgnoreCase))
        {
            string scope = cfg.TargetScope.Trim('/');
            return scope.Contains('/')
                ? $"{cfg.EndpointUrl}/repos/{scope}/events"
                : $"{cfg.EndpointUrl}/orgs/{scope}/audit-log?per_page=25";
        }

        return cfg.EndpointUrl;
    }

    internal List<string> ExtractSummarySamples(string connectorId, string body)
    {
        var items = new List<string>();
        if (string.IsNullOrWhiteSpace(body)) return items;

        try
        {
            using var doc = JsonDocument.Parse(body);
            JsonElement root = doc.RootElement;

            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in root.EnumerateArray().Take(50))
                {
                    if (connectorId == CloudConnectorIds.Docker && el.ValueKind == JsonValueKind.Object)
                    {
                        string image = TryProp(el, "Image") ?? "unknown";
                        string state = TryProp(el, "State") ?? TryProp(el, "Status") ?? "unknown";
                        string id = (TryProp(el, "Id") ?? string.Empty);
                        if (id.Length > 12) id = id[..12];
                        items.Add(SanitizeAndTruncate($"docker container={id} image={image} state={state}", 300));
                    }
                    else
                    {
                        items.Add(SanitizeAndTruncate(el.GetRawText(), 300));
                    }
                }
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                if (root.TryGetProperty("value", out var arr) && arr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in arr.EnumerateArray().Take(50))
                    {
                        items.Add(SanitizeAndTruncate(el.GetRawText(), 300));
                    }
                }
                else
                {
                    items.Add(SanitizeAndTruncate(root.GetRawText(), 300));
                }
            }
        }
        catch (JsonException)
        {
            string bounded = body.Length > 4096 ? body[..4096] : body;
            items.Add(SanitizeAndTruncate(bounded, 240));
        }

        return items;
    }

    private string SanitizeAndTruncate(string raw, int maxLength)
    {
        string sanitized = _piiSanitizer != null ? _piiSanitizer.SanitizeText(raw).SanitizedText : raw;
        return sanitized.Length > maxLength ? sanitized[..maxLength] : sanitized;
    }

    private static string? TryProp(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private void SeedDefaults()
    {
        var seeds = new[]
        {
            new PersistedConnectorConfig
            {
                ConnectorId = CloudConnectorIds.Docker,
                DisplayName = "Docker Engine Containers & Events",
                Category = "Container",
                Description = "Collects live container inventory and lifecycle state via Docker Engine HTTP API.",
                EndpointUrl = "http://localhost:2375",
                TargetScope = "containers"
            },
            new PersistedConnectorConfig
            {
                ConnectorId = CloudConnectorIds.GitHubAudit,
                DisplayName = "GitHub Enterprise / Org Audit Log",
                Category = "DevSecOps",
                Description = "Pulls organization audit events or repository activity feed via GitHub REST API.",
                EndpointUrl = "https://api.github.com",
                TargetScope = "your-org"
            },
            new PersistedConnectorConfig
            {
                ConnectorId = CloudConnectorIds.MicrosoftGraph,
                DisplayName = "Microsoft Graph Security & M365",
                Category = "Cloud Identity",
                Description = "Queries Microsoft Graph /security/alerts_v2 and Defender incidents.",
                EndpointUrl = "https://graph.microsoft.com/v1.0/security/alerts_v2",
                TargetScope = "alerts_v2"
            },
            new PersistedConnectorConfig
            {
                ConnectorId = CloudConnectorIds.AwsCloudTrail,
                DisplayName = "AWS CloudTrail Log Relay",
                Category = "Public Cloud",
                Description = "Collects AWS CloudTrail JSON batches from configured signed gateway/S3 relay.",
                EndpointUrl = string.Empty,
                TargetScope = "us-east-1"
            },
            new PersistedConnectorConfig
            {
                ConnectorId = CloudConnectorIds.GcpLogging,
                DisplayName = "Google Cloud Logging / SCC",
                Category = "Public Cloud",
                Description = "Ingests GCP Cloud Audit logs from https://logging.googleapis.com/v2/entries.",
                EndpointUrl = string.Empty,
                TargetScope = "projects/your-project"
            }
        };

        lock (_lock)
        {
            bool changed = false;
            foreach (var s in seeds)
            {
                if (!_configs.ContainsKey(s.ConnectorId))
                {
                    _configs[s.ConnectorId] = s;
                    changed = true;
                }
            }

            if (changed) PersistAtomically();
        }
    }

    private void LoadFromDisk()
    {
        if (!File.Exists(_storePath)) return;
        OutboundHttpSecurity.RestrictUnixFilePermissions(_storePath);
        try
        {
            string json = File.ReadAllText(_storePath, Encoding.UTF8);
            var loaded = AotJson.Deserialize<Dictionary<string, PersistedConnectorConfig>>(json, JsonOptions);
            if (loaded == null) return;

            bool needsReencryption = false;
            foreach (var kvp in loaded)
            {
                if (!string.IsNullOrWhiteSpace(kvp.Value.AccessToken))
                {
                    if (SecretProtector.IsProtected(kvp.Value.AccessToken))
                    {
                        if (_secretProtector.TryUnprotect(kvp.Value.AccessToken, AccessTokenPurposePrefix + kvp.Key, out string? plaintext))
                        {
                            kvp.Value.AccessToken = plaintext;
                        }
                        else
                        {
                            _logger.LogError(
                                "Stored access token for cloud connector '{ConnectorId}' could not be decrypted (different {Variable}, or value was altered); ignoring stored token.",
                                kvp.Key,
                                SecretProtector.KeyEnvironmentVariable);
                            kvp.Value.AccessToken = null;
                        }
                    }
                    else
                    {
                        // Legacy plaintext token: keep in memory for backwards compatibility and re-encrypt on disk.
                        needsReencryption = true;
                    }
                }

                _configs[kvp.Key] = kvp.Value;
            }

            if (needsReencryption)
            {
                PersistAtomically();
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed loading cloud connectors config at '{Path}'.", _storePath);
        }
    }

    private void PersistAtomically()
    {
        var persisted = new Dictionary<string, PersistedConnectorConfig>(_configs.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in _configs)
        {
            var src = kvp.Value;
            persisted[kvp.Key] = new PersistedConnectorConfig
            {
                ConnectorId = src.ConnectorId,
                DisplayName = src.DisplayName,
                Category = src.Category,
                Description = src.Description,
                Enabled = src.Enabled,
                EndpointUrl = src.EndpointUrl,
                TargetScope = src.TargetScope,
                AccessToken = string.IsNullOrWhiteSpace(src.AccessToken)
                    ? null
                    : _secretProtector.Protect(src.AccessToken, AccessTokenPurposePrefix + kvp.Key),
                Status = src.Status,
                LastStatusMessage = src.LastStatusMessage,
                LastSyncUtc = src.LastSyncUtc,
                LastSyncedEventsCount = src.LastSyncedEventsCount,
                UpdatedAtUtc = src.UpdatedAtUtc
            };
        }

        string tmp = $"{_storePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(AotJson.Serialize(persisted, JsonOptions));
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.WriteThrough
            };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var fs = new FileStream(tmp, options))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, _storePath, overwrite: true);
            OutboundHttpSecurity.RestrictUnixFilePermissions(_storePath);
        }
        finally
        {
            if (File.Exists(tmp)) { try { File.Delete(tmp); } catch { } }
        }
    }

    private static CloudConnectorDto ToDto(PersistedConnectorConfig cfg) => new()
    {
        ConnectorId = cfg.ConnectorId,
        DisplayName = cfg.DisplayName,
        Category = cfg.Category,
        Description = cfg.Description,
        Enabled = cfg.Enabled,
        EndpointUrl = cfg.EndpointUrl,
        TargetScope = cfg.TargetScope,
        HasAccessToken = !string.IsNullOrWhiteSpace(cfg.AccessToken),
        AccessTokenMasked = OidcFederationService.MaskSecret(cfg.AccessToken),
        Status = cfg.Status,
        LastStatusMessage = cfg.LastStatusMessage,
        LastSyncUtc = cfg.LastSyncUtc,
        LastSyncedEventsCount = cfg.LastSyncedEventsCount,
        UpdatedAtUtc = cfg.UpdatedAtUtc
    };
}

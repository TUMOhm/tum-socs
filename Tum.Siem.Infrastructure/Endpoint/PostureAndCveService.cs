// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Production Security Configuration Assessment (SCA) and OSV.dev CVE correlation engine.
/// Evaluates live runtime configuration/filesystem state and queries the pinned OSV.dev batch API
/// with strict fail-closed error semantics (never fabricating CVE results or synthetic SCA passes).
/// </summary>
public sealed class PostureAndCveService : IPostureAndCveService
{
    public const string OsvHttpClientName = "OsvCveClient";
    public const string OsvBatchEndpointUrl = "https://api.osv.dev/v1/querybatch";
    public const int MaxPackagesPerBatch = 100;
    private const int MaxCoordinateFieldLength = 128;
    private static readonly Uri PinnedOsvBatchUri = new(OsvBatchEndpointUrl, UriKind.Absolute);
    private static readonly TimeSpan DefaultOsvTimeout = TimeSpan.FromSeconds(15);

    private static readonly string[] WeakSecretIndicators =
    {
        "changeme",
        "default",
        "password",
        "secret",
        "admin",
        "123456",
        "testkey",
        "demokey",
        "placeholder"
    };

    private readonly TumLogOptions _tumLogOptions;
    private readonly SiemServerOptions _siemOptions;
    private readonly IConfiguration _configuration;
    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly HttpClient? _directHttpClient;
    private readonly ISmartSamplingGovernor? _samplingGovernor;
    private readonly ILogger<PostureAndCveService> _logger;
    private readonly TimeSpan _osvTimeout;
    private readonly Func<string, string?> _environmentReader;

    /// <summary>
    /// Primary DI constructor using <see cref="IHttpClientFactory"/>.
    /// </summary>
    [ActivatorUtilitiesConstructor]
    public PostureAndCveService(
        TumLogOptions tumLogOptions,
        IOptions<SiemServerOptions> siemOptions,
        IConfiguration configuration,
        IHttpClientFactory httpClientFactory,
        ISmartSamplingGovernor? samplingGovernor = null,
        ILogger<PostureAndCveService>? logger = null)
    {
        _tumLogOptions = tumLogOptions ?? throw new ArgumentNullException(nameof(tumLogOptions));
        _siemOptions = siemOptions?.Value ?? new SiemServerOptions();
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _samplingGovernor = samplingGovernor;
        _logger = logger ?? NullLogger<PostureAndCveService>.Instance;
        _osvTimeout = DefaultOsvTimeout;
        _environmentReader = Environment.GetEnvironmentVariable;
    }

    /// <summary>
    /// Constructor overload accepting a caller-supplied <see cref="HttpClient"/> (e.g. with a custom
    /// <see cref="HttpMessageHandler"/>) for deterministic integration/unit testing in test suites.
    /// </summary>
    public PostureAndCveService(
        TumLogOptions tumLogOptions,
        SiemServerOptions siemOptions,
        IConfiguration configuration,
        HttpClient httpClient,
        ISmartSamplingGovernor? samplingGovernor = null,
        ILogger<PostureAndCveService>? logger = null,
        TimeSpan? osvTimeout = null,
        Func<string, string?>? environmentReader = null)
    {
        _tumLogOptions = tumLogOptions ?? throw new ArgumentNullException(nameof(tumLogOptions));
        _siemOptions = siemOptions ?? throw new ArgumentNullException(nameof(siemOptions));
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _directHttpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _samplingGovernor = samplingGovernor;
        _logger = logger ?? NullLogger<PostureAndCveService>.Instance;
        _osvTimeout = osvTimeout is { Ticks: > 0 } ? osvTimeout.Value : DefaultOsvTimeout;
        _environmentReader = environmentReader ?? Environment.GetEnvironmentVariable;
    }

    /// <inheritdoc />
    public ScaBaselineReport EvaluateScaBaseline()
    {
        var controls = new List<ScaControlResult>(9)
        {
            EvaluateWormControl(),
            EvaluatePdpaPiiControl(),
            EvaluateThreatDetectionControl(),
            EvaluateAuthSecretControl(),
            EvaluateCorsOriginControl(),
            EvaluateStorageDirectoryControl(),
            EvaluateNtpSyncControl(),
            EvaluateSamplingAndRiskGuardControl(),
            EvaluateTlsTransportControl()
        };

        int passed = controls.Count(c => string.Equals(c.Status, ScaControlStatus.Pass, StringComparison.Ordinal));
        int warnings = controls.Count(c => string.Equals(c.Status, ScaControlStatus.Warning, StringComparison.Ordinal));
        int failed = controls.Count(c => string.Equals(c.Status, ScaControlStatus.Fail, StringComparison.Ordinal));
        double score = Math.Round((passed / (double)controls.Count) * 100.0, 2);

        string overallStatus = failed > 0
            ? ScaControlStatus.Fail
            : warnings > 0
                ? ScaControlStatus.Warning
                : ScaControlStatus.Pass;

        return new ScaBaselineReport
        {
            EvaluatedAtUtc = DateTimeOffset.UtcNow,
            Hostname = Environment.MachineName,
            OsDescription = RuntimeInformation.OSDescription,
            Environment = string.IsNullOrWhiteSpace(_tumLogOptions.Environment)
                ? _siemOptions.Environment
                : _tumLogOptions.Environment,
            TotalControls = controls.Count,
            PassedCount = passed,
            WarningCount = warnings,
            FailedCount = failed,
            ComplianceScorePercent = score,
            OverallStatus = overallStatus,
            Controls = controls
        };
    }

    /// <inheritdoc />
    public async Task<CveScanResponse> ScanPackagesForCvesAsync(
        CveScanRequest request,
        CancellationToken cancellationToken = default)
    {
        var validatedPackages = ValidateCveScanRequest(request);

        var queryPayload = new JsonObject
        {
            ["queries"] = new JsonArray(validatedPackages.Select(p => (JsonNode)new JsonObject
            {
                ["version"] = p.Version,
                ["package"] = new JsonObject
                {
                    ["name"] = p.Name,
                    ["ecosystem"] = p.Ecosystem
                }
            }).ToArray())
        };

        string requestJson = queryPayload.ToJsonString();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, PinnedOsvBatchUri);
        httpRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        httpRequest.Content = new StringContent(requestJson, Encoding.UTF8, "application/json");

        HttpClient client = _directHttpClient ?? _httpClientFactory!.CreateClient(OsvHttpClientName);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_osvTimeout);

        HttpResponseMessage response;
        try
        {
            response = await client
                .SendAsync(httpRequest, HttpCompletionOption.ResponseContentRead, timeoutCts.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "OSV.dev querybatch timed out after {TimeoutSeconds}s for {PackageCount} package(s).",
                _osvTimeout.TotalSeconds, validatedPackages.Count);
            throw new OsvUpstreamUnavailableException(
                $"OSV.dev batch vulnerability query timed out after {_osvTimeout.TotalSeconds:F1}s.",
                ex);
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "OSV.dev querybatch network request failed: {Message}", ex.Message);
            throw new OsvUpstreamUnavailableException(
                $"Unable to reach OSV.dev batch API ({OsvBatchEndpointUrl}): {ex.Message}",
                ex);
        }

        using (response)
        {
            string responseBody;
            try
            {
                responseBody = await response.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new OsvUpstreamUnavailableException(
                    $"Reading OSV.dev response body timed out after {_osvTimeout.TotalSeconds:F1}s.",
                    ex);
            }

            if (!response.IsSuccessStatusCode)
            {
                string snippet = TruncateForDiagnostic(responseBody, 200);
                _logger.LogWarning(
                    "OSV.dev querybatch returned HTTP {StatusCode}: {Snippet}",
                    (int)response.StatusCode,
                    snippet);
                throw new OsvUpstreamUnavailableException(
                    $"OSV.dev batch API returned HTTP {(int)response.StatusCode} ({response.ReasonPhrase}).");
            }

            return ParseOsvBatchResponse(validatedPackages, responseBody);
        }
    }

    private ScaControlResult EvaluateWormControl()
    {
        bool retentionOk = _tumLogOptions.WormRetentionDays >= 90;
        bool merkleOk = _tumLogOptions.EnableMerkleChaining;

        string status = retentionOk && merkleOk ? ScaControlStatus.Pass : ScaControlStatus.Fail;
        string evidence = $"WormRetentionDays={_tumLogOptions.WormRetentionDays} (required >= 90), EnableMerkleChaining={_tumLogOptions.EnableMerkleChaining}.";
        string remediation = status == ScaControlStatus.Pass
            ? "None required."
            : "Set WormRetentionDays >= 90 and EnableMerkleChaining = true to satisfy Thai CCA B.E. 2560 Section 26.";

        return new ScaControlResult
        {
            ControlId = "CCA-26-WORM",
            Title = "WORM Retention & SHA-256 Merkle Chaining",
            Category = "Compliance",
            StandardReference = "Thai CCA B.E. 2560 Sec. 26",
            Status = status,
            Evidence = evidence,
            Remediation = remediation
        };
    }

    private ScaControlResult EvaluatePdpaPiiControl()
    {
        if (!_tumLogOptions.EnableAutoPiiMasking)
        {
            return new ScaControlResult
            {
                ControlId = "PDPA-PII",
                Title = "Automatic Inbound PII & Secret Redaction",
                Category = "DataProtection",
                StandardReference = "Thai PDPA B.E. 2562 / EI-VS Sec. 3",
                Status = ScaControlStatus.Fail,
                Evidence = "EnableAutoPiiMasking=false; Thai Citizen IDs, PANs, and credentials are not automatically redacted.",
                Remediation = "Enable Siem:EnableAutoPiiMasking=true and ensure all core PII masks are active."
            };
        }

        var disabledCoreMasks = new List<string>();
        if (!_tumLogOptions.MaskThaiNationalId) disabledCoreMasks.Add(nameof(TumLogOptions.MaskThaiNationalId));
        if (!_tumLogOptions.MaskCreditCard) disabledCoreMasks.Add(nameof(TumLogOptions.MaskCreditCard));
        if (!_tumLogOptions.MaskBearerToken) disabledCoreMasks.Add(nameof(TumLogOptions.MaskBearerToken));
        if (!_tumLogOptions.MaskSecretsAndPasswords) disabledCoreMasks.Add(nameof(TumLogOptions.MaskSecretsAndPasswords));

        if (disabledCoreMasks.Count > 0)
        {
            return new ScaControlResult
            {
                ControlId = "PDPA-PII",
                Title = "Automatic Inbound PII & Secret Redaction",
                Category = "DataProtection",
                StandardReference = "Thai PDPA B.E. 2562 / EI-VS Sec. 3",
                Status = ScaControlStatus.Warning,
                Evidence = $"EnableAutoPiiMasking=true, but core masks disabled: {string.Join(", ", disabledCoreMasks)}.",
                Remediation = "Re-enable Thai National ID, PAN, Bearer Token, and Secret/Password masks in compliance policy."
            };
        }

        return new ScaControlResult
        {
            ControlId = "PDPA-PII",
            Title = "Automatic Inbound PII & Secret Redaction",
            Category = "DataProtection",
            StandardReference = "Thai PDPA B.E. 2562 / EI-VS Sec. 3",
            Status = ScaControlStatus.Pass,
            Evidence = "EnableAutoPiiMasking=true with Thai National ID (Mod-11), PAN (Luhn), JWT, and Secret masks active.",
            Remediation = "None required."
        };
    }

    private ScaControlResult EvaluateThreatDetectionControl()
    {
        bool active = _tumLogOptions.EnableThreatDetection && _tumLogOptions.DefenseMode != ThreatDefenseMode.Disabled;
        string status = active ? ScaControlStatus.Pass : ScaControlStatus.Fail;
        string evidence = $"EnableThreatDetection={_tumLogOptions.EnableThreatDetection}, DefenseMode={_tumLogOptions.DefenseMode}.";
        string remediation = active
            ? "None required."
            : "Set Siem:EnableThreatDetection=true and configure DefenseMode to AuditOnly or ActiveBlock.";

        return new ScaControlResult
        {
            ControlId = "SIEM-THREAT",
            Title = "Real-Time Inbound Threat Detection",
            Category = "Detection",
            StandardReference = "ISO/IEC 27001 A.12.4",
            Status = status,
            Evidence = evidence,
            Remediation = remediation
        };
    }

    private ScaControlResult EvaluateAuthSecretControl()
    {
        string? configSecret = _configuration["Auth:SigningKey"];
        string source = "Auth:SigningKey";
        string? effectiveSecret = configSecret;

        if (string.IsNullOrWhiteSpace(effectiveSecret))
        {
            effectiveSecret = _environmentReader("TUM_AUTH_SECRET");
            source = "TUM_AUTH_SECRET";
        }

        if (string.IsNullOrWhiteSpace(effectiveSecret))
        {
            return new ScaControlResult
            {
                ControlId = "AUTH-SECRET",
                Title = "Persistent HMAC Token Signing Key",
                Category = "Authentication",
                StandardReference = "EI-VS Sec. 1.3 / OWASP ASVS V3",
                Status = ScaControlStatus.Fail,
                Evidence = "Neither Auth:SigningKey nor TUM_AUTH_SECRET is configured; AuthService falls back to an ephemeral per-process key.",
                Remediation = "Provision a high-entropy >= 32-byte signing key via Auth:SigningKey or TUM_AUTH_SECRET."
            };
        }

        byte[] keyBytes = Encoding.UTF8.GetBytes(effectiveSecret);
        bool isWeakPattern = IsWeakSecret(effectiveSecret);

        if (isWeakPattern || keyBytes.Length < 16)
        {
            return new ScaControlResult
            {
                ControlId = "AUTH-SECRET",
                Title = "Persistent HMAC Token Signing Key",
                Category = "Authentication",
                StandardReference = "EI-VS Sec. 1.3 / OWASP ASVS V3",
                Status = ScaControlStatus.Fail,
                Evidence = $"Signing key from {source} is weak or too short (length={keyBytes.Length} bytes; minimum 32 bytes recommended).",
                Remediation = "Replace the signing key with a CSPRNG-generated secret of at least 32 random bytes."
            };
        }

        if (keyBytes.Length < 32)
        {
            return new ScaControlResult
            {
                ControlId = "AUTH-SECRET",
                Title = "Persistent HMAC Token Signing Key",
                Category = "Authentication",
                StandardReference = "EI-VS Sec. 1.3 / OWASP ASVS V3",
                Status = ScaControlStatus.Warning,
                Evidence = $"Signing key configured via {source} with length={keyBytes.Length} bytes (< 32 bytes; SHA-256 key derivation active).",
                Remediation = "Rotate to a >= 32-byte CSPRNG secret for full 256-bit HMAC entropy."
            };
        }

        return new ScaControlResult
        {
            ControlId = "AUTH-SECRET",
            Title = "Persistent HMAC Token Signing Key",
            Category = "Authentication",
            StandardReference = "EI-VS Sec. 1.3 / OWASP ASVS V3",
            Status = ScaControlStatus.Pass,
            Evidence = $"Persistent signing key configured via {source} (length={keyBytes.Length} bytes, >= 32 bytes).",
            Remediation = "None required."
        };
    }

    private ScaControlResult EvaluateCorsOriginControl()
    {
        string[] origins = _siemOptions.CorsOrigins ?? Array.Empty<string>();
        bool hasWildcard = origins.Any(o =>
            !string.IsNullOrWhiteSpace(o) &&
            o.Contains('*', StringComparison.Ordinal));

        if (hasWildcard)
        {
            return new ScaControlResult
            {
                ControlId = "CORS-ORIGIN",
                Title = "Strict CORS Origin Allow-List",
                Category = "NetworkSecurity",
                StandardReference = "OWASP ASVS V14.5",
                Status = ScaControlStatus.Fail,
                Evidence = $"Wildcard origin '*' detected in Siem:CorsOrigins ({string.Join(", ", origins)}).",
                Remediation = "Remove wildcard '*' entries from Siem:CorsOrigins and explicitly enumerate trusted frontend origins."
            };
        }

        var validOrigins = origins.Where(o => !string.IsNullOrWhiteSpace(o)).ToArray();
        if (validOrigins.Length == 0)
        {
            return new ScaControlResult
            {
                ControlId = "CORS-ORIGIN",
                Title = "Strict CORS Origin Allow-List",
                Category = "NetworkSecurity",
                StandardReference = "OWASP ASVS V14.5",
                Status = ScaControlStatus.Warning,
                Evidence = "Siem:CorsOrigins is empty; runtime defaults to localhost origins only.",
                Remediation = "Configure explicit production frontend origins in Siem:CorsOrigins."
            };
        }

        return new ScaControlResult
        {
            ControlId = "CORS-ORIGIN",
            Title = "Strict CORS Origin Allow-List",
            Category = "NetworkSecurity",
            StandardReference = "OWASP ASVS V14.5",
            Status = ScaControlStatus.Pass,
            Evidence = $"Explicit CORS allow-list configured with {validOrigins.Length} origin(s) and no wildcards.",
            Remediation = "None required."
        };
    }

    private ScaControlResult EvaluateStorageDirectoryControl()
    {
        string rawDir = string.IsNullOrWhiteSpace(_tumLogOptions.StorageDirectory)
            ? _siemOptions.StorageDirectory
            : _tumLogOptions.StorageDirectory;

        if (string.IsNullOrWhiteSpace(rawDir))
        {
            return new ScaControlResult
            {
                ControlId = "STORAGE-DIR",
                Title = "Durable WORM Storage Directory Availability",
                Category = "StorageDurability",
                StandardReference = "EI-VS Sec. 1.4 / Thai CCA Sec. 26",
                Status = ScaControlStatus.Fail,
                Evidence = "StorageDirectory is empty or unset.",
                Remediation = "Configure a persistent, writable Siem:StorageDirectory on durable disk storage."
            };
        }

        string resolvedPath = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        if (!Directory.Exists(resolvedPath))
        {
            return new ScaControlResult
            {
                ControlId = "STORAGE-DIR",
                Title = "Durable WORM Storage Directory Availability",
                Category = "StorageDurability",
                StandardReference = "EI-VS Sec. 1.4 / Thai CCA Sec. 26",
                Status = ScaControlStatus.Fail,
                Evidence = $"StorageDirectory '{resolvedPath}' does not exist on disk.",
                Remediation = "Create and mount the configured StorageDirectory with write permissions for the SIEM service account."
            };
        }

        string probeFile = Path.Combine(resolvedPath, $".sca_write_probe_{Guid.NewGuid():N}.tmp");
        try
        {
            using (var fs = new FileStream(
                       probeFile,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 64,
                       options: FileOptions.DeleteOnClose))
            {
                fs.WriteByte(0x50);
                fs.Flush(flushToDisk: true);
            }

            return new ScaControlResult
            {
                ControlId = "STORAGE-DIR",
                Title = "Durable WORM Storage Directory Availability",
                Category = "StorageDurability",
                StandardReference = "EI-VS Sec. 1.4 / Thai CCA Sec. 26",
                Status = ScaControlStatus.Pass,
                Evidence = $"StorageDirectory '{resolvedPath}' exists and passed live write-flush probe.",
                Remediation = "None required."
            };
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return new ScaControlResult
            {
                ControlId = "STORAGE-DIR",
                Title = "Durable WORM Storage Directory Availability",
                Category = "StorageDurability",
                StandardReference = "EI-VS Sec. 1.4 / Thai CCA Sec. 26",
                Status = ScaControlStatus.Fail,
                Evidence = $"StorageDirectory '{resolvedPath}' is not writable: {ex.GetType().Name} - {ex.Message}",
                Remediation = "Grant write permissions on StorageDirectory or point to a writable persistent volume."
            };
        }
    }

    private ScaControlResult EvaluateNtpSyncControl()
    {
        string ntpHost = (_tumLogOptions.NtpServerHost ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(ntpHost))
        {
            return new ScaControlResult
            {
                ControlId = "NTP-SYNC",
                Title = "Authoritative Stratum 1 NTP Time Reference",
                Category = "TimeSync",
                StandardReference = "Thai CCA B.E. 2560 Sec. 26",
                Status = ScaControlStatus.Fail,
                Evidence = "NtpServerHost is empty or unconfigured.",
                Remediation = "Configure Siem:NtpServerHost to an authoritative NTP server (e.g. time.navy.mi.th or time.nist.gov)."
            };
        }

        if (string.Equals(ntpHost, "localhost", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(ntpHost, "127.0.0.1", StringComparison.Ordinal) ||
            string.Equals(ntpHost, "::1", StringComparison.Ordinal))
        {
            return new ScaControlResult
            {
                ControlId = "NTP-SYNC",
                Title = "Authoritative Stratum 1 NTP Time Reference",
                Category = "TimeSync",
                StandardReference = "Thai CCA B.E. 2560 Sec. 26",
                Status = ScaControlStatus.Warning,
                Evidence = $"NtpServerHost='{ntpHost}' references loopback rather than an external authoritative Stratum 1 clock.",
                Remediation = "Point Siem:NtpServerHost to a verifiable external Stratum 1/2 NTP source (e.g. time.navy.mi.th)."
            };
        }

        return new ScaControlResult
        {
            ControlId = "NTP-SYNC",
            Title = "Authoritative Stratum 1 NTP Time Reference",
            Category = "TimeSync",
            StandardReference = "Thai CCA B.E. 2560 Sec. 26",
            Status = ScaControlStatus.Pass,
            Evidence = $"NtpServerHost='{ntpHost}' configured.",
            Remediation = "None required."
        };
    }

    private ScaControlResult EvaluateSamplingAndRiskGuardControl()
    {
        double threshold = _siemOptions.AlertRiskThreshold;
        var governorStats = _samplingGovernor?.GetStats();

        if (double.IsNaN(threshold) || double.IsInfinity(threshold) || threshold <= 0.0 || threshold > 100.0)
        {
            return new ScaControlResult
            {
                ControlId = "SAMPLE-GUARD",
                Title = "Alert Risk Threshold & Smart Sampling Bounds",
                Category = "Governance",
                StandardReference = "ISO/IEC 27001 A.12.4 / SOC Operations",
                Status = ScaControlStatus.Fail,
                Evidence = $"AlertRiskThreshold={threshold.ToString(CultureInfo.InvariantCulture)} is outside legal range (0, 100].",
                Remediation = "Configure Siem:AlertRiskThreshold within operational bounds [20, 95]."
            };
        }

        if (governorStats != null && (governorStats.SurgeThresholdEps < 100 || governorStats.BenignSampleRate < 1 || governorStats.BenignSampleRate > 1000))
        {
            return new ScaControlResult
            {
                ControlId = "SAMPLE-GUARD",
                Title = "Alert Risk Threshold & Smart Sampling Bounds",
                Category = "Governance",
                StandardReference = "ISO/IEC 27001 A.12.4 / SOC Operations",
                Status = ScaControlStatus.Fail,
                Evidence = $"SmartSamplingGovernor out of bounds: SurgeThresholdEps={governorStats.SurgeThresholdEps} (min 100), BenignSampleRate={governorStats.BenignSampleRate} (allowed 1..1000).",
                Remediation = "Adjust SmartSamplingGovernor thresholds to SurgeThresholdEps >= 100 and BenignSampleRate within [1, 1000]."
            };
        }

        string govSummary = governorStats != null
            ? $"; Governor(SurgeThresholdEps={governorStats.SurgeThresholdEps}, BenignSampleRate=1:{governorStats.BenignSampleRate}, ForceSurgeMode={governorStats.ForceSurgeMode})"
            : string.Empty;

        if (threshold < 20.0 || threshold > 95.0)
        {
            return new ScaControlResult
            {
                ControlId = "SAMPLE-GUARD",
                Title = "Alert Risk Threshold & Smart Sampling Bounds",
                Category = "Governance",
                StandardReference = "ISO/IEC 27001 A.12.4 / SOC Operations",
                Status = ScaControlStatus.Warning,
                Evidence = $"AlertRiskThreshold={threshold.ToString("F1", CultureInfo.InvariantCulture)} is outside recommended operational window [20.0, 95.0]{govSummary}.",
                Remediation = "Tune Siem:AlertRiskThreshold between 20.0 and 95.0 to avoid alert fatigue or missed high-risk detections."
            };
        }

        return new ScaControlResult
        {
            ControlId = "SAMPLE-GUARD",
            Title = "Alert Risk Threshold & Smart Sampling Bounds",
            Category = "Governance",
            StandardReference = "ISO/IEC 27001 A.12.4 / SOC Operations",
            Status = ScaControlStatus.Pass,
            Evidence = $"AlertRiskThreshold={threshold.ToString("F1", CultureInfo.InvariantCulture)} within operational bounds [20.0, 95.0]{govSummary}.",
            Remediation = "None required."
        };
    }

    private ScaControlResult EvaluateTlsTransportControl()
    {
        string urls = _configuration["ASPNETCORE_URLS"]
            ?? _environmentReader("ASPNETCORE_URLS")
            ?? string.Empty;
        string? certPath = _configuration["Kestrel:Certificates:Default:Path"]
            ?? _environmentReader("ASPNETCORE_Kestrel__Certificates__Default__Path");
        string? pgConn = _configuration.GetConnectionString("AppDatabase")
            ?? _environmentReader("ConnectionStrings__AppDatabase");

        bool hasHttpsBinding = urls.Contains("https://", StringComparison.OrdinalIgnoreCase);
        bool hasCertFile = !string.IsNullOrWhiteSpace(certPath) && File.Exists(certPath);
        bool hasPg = !string.IsNullOrWhiteSpace(pgConn);
        bool pgVerifyFull = !hasPg
            || pgConn!.Contains("SSL Mode=VerifyFull", StringComparison.OrdinalIgnoreCase)
            || pgConn.Contains("SslMode=VerifyFull", StringComparison.OrdinalIgnoreCase)
            || pgConn.Contains("SSL Mode=VerifyCA", StringComparison.OrdinalIgnoreCase)
            || pgConn.Contains("SSL Mode=Require", StringComparison.OrdinalIgnoreCase);

        bool isProduction = string.Equals(
            string.IsNullOrWhiteSpace(_tumLogOptions.Environment) ? _siemOptions.Environment : _tumLogOptions.Environment,
            "Production",
            StringComparison.OrdinalIgnoreCase);

        if (hasHttpsBinding && hasCertFile && pgVerifyFull)
        {
            string dbEvidence = hasPg ? "; PostgreSQL TLS enforced" : "; ControlPlane=LocalJsonStorage";
            return new ScaControlResult
            {
                ControlId = "TLS-TRANSPORT",
                Title = "Mandatory End-to-End SSL/TLS Transport Security",
                Category = "Transport",
                StandardReference = "CIS Docker / ISO 27001 A.13.2 / NIST SP 800-52r2",
                Status = ScaControlStatus.Pass,
                Evidence = $"HTTPS listener active ({urls}) with X.509 certificate '{Path.GetFileName(certPath)}'{dbEvidence}.",
                Remediation = "None required."
            };
        }

        if (hasPg && !pgVerifyFull)
        {
            return new ScaControlResult
            {
                ControlId = "TLS-TRANSPORT",
                Title = "Mandatory End-to-End SSL/TLS Transport Security",
                Category = "Transport",
                StandardReference = "CIS Docker / ISO 27001 A.13.2 / NIST SP 800-52r2",
                Status = ScaControlStatus.Fail,
                Evidence = "PostgreSQL AppDatabase connection string does not enforce SSL Mode=VerifyFull/VerifyCA/Require.",
                Remediation = "Generate internal PKI certs (generate-certs.yml) and append 'SSL Mode=VerifyFull;Root Certificate=/app/certs/root-ca.pem' to ConnectionStrings:AppDatabase."
            };
        }

        return new ScaControlResult
        {
            ControlId = "TLS-TRANSPORT",
            Title = "Mandatory End-to-End SSL/TLS Transport Security",
            Category = "Transport",
            StandardReference = "CIS Docker / ISO 27001 A.13.2 / NIST SP 800-52r2",
            Status = isProduction ? ScaControlStatus.Fail : ScaControlStatus.Warning,
            Evidence = $"Plaintext or unverified HTTP binding detected (ASPNETCORE_URLS='{(string.IsNullOrWhiteSpace(urls) ? "(default)" : urls)}', CertConfigured={hasCertFile}).",
            Remediation = "Run 'docker compose -f generate-certs.yml run --rm cert-generator', mount X.509 cert/key, set ASPNETCORE_URLS=https://+:5200 and TUM_REQUIRE_TLS=true."
        };
    }

    private static List<PackageCoordinate> ValidateCveScanRequest(CveScanRequest request)
    {
        if (request == null || request.Packages == null || request.Packages.Count == 0)
        {
            throw new CveScanValidationException("At least one package coordinate (ecosystem, name, version) is required.");
        }

        if (request.Packages.Count > MaxPackagesPerBatch)
        {
            throw new CveScanValidationException(
                $"Batch size {request.Packages.Count} exceeds maximum allowed limit of {MaxPackagesPerBatch} packages per scan.");
        }

        var normalized = new List<PackageCoordinate>(request.Packages.Count);
        for (int i = 0; i < request.Packages.Count; i++)
        {
            var pkg = request.Packages[i];
            if (pkg == null)
            {
                throw new CveScanValidationException($"Package entry at index {i} cannot be null.");
            }

            string ecosystem = (pkg.Ecosystem ?? string.Empty).Trim();
            string name = (pkg.Name ?? string.Empty).Trim();
            string version = (pkg.Version ?? string.Empty).Trim();

            if (string.IsNullOrWhiteSpace(ecosystem) ||
                string.IsNullOrWhiteSpace(name) ||
                string.IsNullOrWhiteSpace(version))
            {
                throw new CveScanValidationException(
                    $"Package entry at index {i} must provide non-empty ecosystem, name, and version.");
            }

            if (ecosystem.Length > MaxCoordinateFieldLength ||
                name.Length > MaxCoordinateFieldLength ||
                version.Length > MaxCoordinateFieldLength)
            {
                throw new CveScanValidationException(
                    $"Package entry at index {i} exceeds maximum field length of {MaxCoordinateFieldLength} characters.");
            }

            if (ContainsControlChars(ecosystem) || ContainsControlChars(name) || ContainsControlChars(version))
            {
                throw new CveScanValidationException(
                    $"Package entry at index {i} contains invalid control characters.");
            }

            normalized.Add(new PackageCoordinate
            {
                Ecosystem = ecosystem,
                Name = name,
                Version = version
            });
        }

        return normalized;
    }

    private static CveScanResponse ParseOsvBatchResponse(
        IReadOnlyList<PackageCoordinate> queriedPackages,
        string responseBody)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(responseBody);
        }
        catch (JsonException ex)
        {
            throw new OsvUpstreamUnavailableException("OSV.dev returned malformed JSON response.", ex);
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("results", out var resultsElement) ||
                resultsElement.ValueKind != JsonValueKind.Array)
            {
                throw new OsvUpstreamUnavailableException(
                    "OSV.dev batch response is missing expected 'results' array.");
            }

            if (resultsElement.GetArrayLength() != queriedPackages.Count)
            {
                throw new OsvUpstreamUnavailableException(
                    $"OSV.dev batch response length mismatch: queried {queriedPackages.Count} package(s), received {resultsElement.GetArrayLength()} result(s).");
            }

            var packageResults = new List<PackageCveResult>(queriedPackages.Count);
            int vulnerablePackages = 0;
            int totalVulns = 0;

            for (int i = 0; i < queriedPackages.Count; i++)
            {
                var pkg = queriedPackages[i];
                var resultItem = resultsElement[i];
                var matches = new List<CveVulnerabilityMatch>();

                if (resultItem.ValueKind == JsonValueKind.Object &&
                    resultItem.TryGetProperty("vulns", out var vulnsElement) &&
                    vulnsElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var vuln in vulnsElement.EnumerateArray())
                    {
                        if (vuln.ValueKind != JsonValueKind.Object)
                        {
                            continue;
                        }

                        string id = TryGetString(vuln, "id") ?? string.Empty;
                        if (string.IsNullOrWhiteSpace(id))
                        {
                            continue;
                        }

                        var aliases = ExtractAliases(vuln);
                        string summary = TryGetString(vuln, "summary")
                            ?? TryGetString(vuln, "details")
                            ?? string.Empty;
                        (string severity, string? cvssScore) = ExtractSeverityAndCvss(vuln);
                        DateTimeOffset? publishedUtc = TryGetDateTimeOffset(vuln, "published");
                        DateTimeOffset? modifiedUtc = TryGetDateTimeOffset(vuln, "modified");

                        matches.Add(new CveVulnerabilityMatch
                        {
                            Id = id,
                            Aliases = aliases,
                            Summary = TruncateForDiagnostic(summary, 500),
                            Severity = severity,
                            CvssScore = cvssScore,
                            PublishedUtc = publishedUtc,
                            ModifiedUtc = modifiedUtc,
                            ReferenceUrl = $"https://osv.dev/vulnerability/{Uri.EscapeDataString(id)}"
                        });
                    }
                }

                if (matches.Count > 0)
                {
                    vulnerablePackages++;
                    totalVulns += matches.Count;
                }

                packageResults.Add(new PackageCveResult
                {
                    Ecosystem = pkg.Ecosystem,
                    Name = pkg.Name,
                    Version = pkg.Version,
                    VulnerabilityCount = matches.Count,
                    Vulnerabilities = matches
                });
            }

            return new CveScanResponse
            {
                ScannedAtUtc = DateTimeOffset.UtcNow,
                DataSource = OsvBatchEndpointUrl,
                TotalPackagesScanned = queriedPackages.Count,
                VulnerablePackagesCount = vulnerablePackages,
                TotalVulnerabilitiesFound = totalVulns,
                Results = packageResults
            };
        }
    }

    private static IReadOnlyList<string> ExtractAliases(JsonElement vuln)
    {
        if (!vuln.TryGetProperty("aliases", out var aliasesEl) || aliasesEl.ValueKind != JsonValueKind.Array)
        {
            return Array.Empty<string>();
        }

        var list = new List<string>();
        foreach (var item in aliasesEl.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                string? val = item.GetString();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    list.Add(val);
                }
            }
        }

        return list;
    }

    private static (string Severity, string? CvssScore) ExtractSeverityAndCvss(JsonElement vuln)
    {
        string? severity = null;
        string? cvssScore = null;

        if (vuln.TryGetProperty("database_specific", out var dbSpec) &&
            dbSpec.ValueKind == JsonValueKind.Object)
        {
            string? dbSev = TryGetString(dbSpec, "severity");
            if (!string.IsNullOrWhiteSpace(dbSev))
            {
                severity = dbSev.Trim().ToUpperInvariant();
            }
        }

        if (vuln.TryGetProperty("severity", out var sevArray) && sevArray.ValueKind == JsonValueKind.Array)
        {
            foreach (var sevEntry in sevArray.EnumerateArray())
            {
                if (sevEntry.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string? score = TryGetString(sevEntry, "score");
                if (!string.IsNullOrWhiteSpace(score))
                {
                    cvssScore = score.Trim();
                    if (severity == null &&
                        double.TryParse(cvssScore, NumberStyles.Float, CultureInfo.InvariantCulture, out double numeric))
                    {
                        severity = numeric >= 9.0 ? "CRITICAL"
                            : numeric >= 7.0 ? "HIGH"
                            : numeric >= 4.0 ? "MODERATE"
                            : "LOW";
                    }

                    break;
                }
            }
        }

        return (severity ?? "UNKNOWN", cvssScore);
    }

    private static string? TryGetString(JsonElement obj, string propertyName)
    {
        return obj.TryGetProperty(propertyName, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()
            : null;
    }

    private static DateTimeOffset? TryGetDateTimeOffset(JsonElement obj, string propertyName)
    {
        string? raw = TryGetString(obj, propertyName);
        return !string.IsNullOrWhiteSpace(raw) &&
               DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed)
            ? parsed
            : null;
    }

    private static bool IsWeakSecret(string secret)
    {
        string trimmed = secret.Trim();
        if (trimmed.Distinct().Count() <= 3)
        {
            return true;
        }

        foreach (string indicator in WeakSecretIndicators)
        {
            if (trimmed.Contains(indicator, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (char c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }

    private static string TruncateForDiagnostic(string value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        string singleLine = value.Replace("\r", " ").Replace("\n", " ").Trim();
        return singleLine.Length <= maxLength ? singleLine : singleLine[..maxLength] + "...";
    }
}

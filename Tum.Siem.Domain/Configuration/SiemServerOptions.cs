// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Strongly-typed configuration options for the TUM OpenSIEM Server.
/// </summary>
public sealed class SiemServerOptions
{
    public const string SectionName = "Siem";

    public string ApplicationName { get; set; } = "TUM-OpenSIEM-Core";
    public string Environment { get; set; } = "Production";
    public bool EnableAutoPiiMasking { get; set; } = true;
    public bool EnableThreatDetection { get; set; } = true;
    public bool EnableMerkleChaining { get; set; } = true;

    /// <summary>
    /// Demo and lab tools (sample dataset catalog and loader in the API; attack simulator, dataset loader and cyber
    /// range in the console). Off by default: on a production node they would inject synthetic events into the
    /// WORM ledger and fire real alerts. Turn on only for demos and test environments (<c>Siem:EnableDemoTools</c>).
    /// </summary>
    public bool EnableDemoTools { get; set; }
    public int WormRetentionDays { get; set; } = 90;
    public string RetentionPolicyName { get; set; } = "Global Default";
    public int AdvisoryMinRetentionDays { get; set; } = 90;
    public int MaxWormRetentionDays { get; set; } = 3650;
    public bool EnforcePolicyFloor { get; set; } = false;
    public string StorageDirectory { get; set; } = "tum_logs";
    public int RecentEntryCacheSize { get; set; } = 10_000;
    public string RulesDirectory { get; set; } = "rules";

    /// <summary>
    /// Optional directory scanned at startup and on explicit reload for operator-supplied external Sigma (.yml/.yaml) rules
    /// (for example, an external SigmaHQ pack mounted outside the repository). Unset or empty disables folder scanning.
    /// </summary>
    public string? ExternalRulesDirectory { get; set; }

    /// <summary>Maximum allowed byte size of a single external Sigma YAML rule file (default 512 KB).</summary>
    public long ExternalRulesMaxFileBytes { get; set; } = 512 * 1024;

    /// <summary>Maximum number of files accepted per external rule import request (default 50).</summary>
    public int ExternalRulesMaxFilesPerImport { get; set; } = 50;

    /// <summary>Maximum number of rule entries extracted from a single external ZIP archive (default 500).</summary>
    public int ExternalRulesMaxZipEntries { get; set; } = 500;

    /// <summary>Maximum total uncompressed bytes allowed when reading an external ZIP archive (default 10 MB).</summary>
    public long ExternalRulesMaxZipUncompressedBytes { get; set; } = 10 * 1024 * 1024;

    /// <summary>Maximum number of external YAML files scanned from <see cref="ExternalRulesDirectory"/> during startup or reload (default 2000).</summary>
    public int ExternalRulesMaxDirectoryFiles { get; set; } = 2000;

    /// <summary>
    /// HMAC-SHA256 key (at least 32 characters) that signs SOAR automation webhooks and verifies the automation's
    /// callbacks (<c>Siem:SoarWebhookSigningKey</c>). Unset: webhooks are sent unsigned and callbacks are refused.
    /// </summary>
    public string? SoarWebhookSigningKey { get; set; }
    public double AlertRiskThreshold { get; set; } = 70.0;
    public string NtpServerHost { get; set; } = "pool.ntp.org";
    public string DisplayCalendar { get; set; } = DisplayCalendarSystems.DefaultCalendar;
    public string DisplayTimeZone { get; set; } = DisplayCalendarSystems.DefaultTimeZone;
    public string[] CorsOrigins { get; set; } = ["http://localhost:5173", "http://localhost:5200"];

    /// <summary>TTL (seconds) for cached WORM chain verification on <c>GET /api/status</c> (min 1s, default 300s).</summary>
    public int StatusIntegrityCacheTtlSeconds { get; set; } = 300;

    /// <summary>Upper bound (seconds) on serving a stale WORM integrity snapshot while refreshing (min TTL, default 600s).</summary>
    public int StatusMaxStaleIntegrityAgeSeconds { get; set; } = 600;

    /// <summary>Cold-start wait budget (seconds) on <c>GET /api/status</c> before failing closed to Degraded (min 1s, default 3s).</summary>
    public int StatusColdStartVerifyWaitSeconds { get; set; } = 3;

    /// <summary>Deadline (seconds) for detached background WORM verification triggered by <c>GET /api/status</c> (min 5s, default 120s).</summary>
    public int StatusBackgroundVerifyTimeoutSeconds { get; set; } = 120;

    /// <summary>Default lookback window (hours) for <c>GET /api/logs/query</c> when <c>fromUtc</c> is omitted (1..8760, default 24h).</summary>
    public int DefaultLogQueryWindowHours { get; set; } = 24;

    /// <summary>Maximum number of log entries accepted per <c>POST /api/logs/ingest/batch</c> request (1..5000, default 500).</summary>
    public int MaxIngestBatchSize { get; set; } = 500;

    /// <summary>Optional external HTTPS origin (e.g. when behind a TLS-terminating reverse proxy) used for agent enrollment URLs.</summary>
    public string? PublicBaseUrl { get; set; }
}

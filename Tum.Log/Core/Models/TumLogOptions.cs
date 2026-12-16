// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Logging
{
    /// <summary>
    /// Configuration options for the TUMLog Sovereign Application-Layer Logging and Compliance Engine.
    /// </summary>
    public class TumLogOptions
    {
        /// <summary>
        /// Gets or sets the application name stamped on all generated log entries.
        /// </summary>
        public string ApplicationName { get; set; } = "TUM-Application";

        /// <summary>
        /// Gets or sets the deployment environment name (e.g. 'Production', 'Staging', 'Development').
        /// </summary>
        public string Environment { get; set; } = "Production";

        /// <summary>
        /// Gets or sets a value indicating whether automatic PII detection and redaction is enabled.
        /// </summary>
        public bool EnableAutoPiiMasking { get; set; } = true;

        /// <summary>Gets or sets whether Thai National IDs (Modulo-11) are masked.</summary>
        public bool MaskThaiNationalId { get; set; } = true;

        /// <summary>Gets or sets whether Credit/Debit Card numbers (Luhn) are masked.</summary>
        public bool MaskCreditCard { get; set; } = true;

        /// <summary>Gets or sets whether Thai/international phone numbers are masked.</summary>
        public bool MaskPhoneNumber { get; set; } = true;

        /// <summary>Gets or sets whether email addresses are masked.</summary>
        public bool MaskEmailAddress { get; set; } = true;

        /// <summary>Gets or sets whether passport numbers are masked.</summary>
        public bool MaskPassportNumber { get; set; } = true;

        /// <summary>Gets or sets whether Bearer JWT tokens are masked.</summary>
        public bool MaskBearerToken { get; set; } = true;

        /// <summary>Gets or sets whether JSON secrets, passwords, and API keys are masked.</summary>
        public bool MaskSecretsAndPasswords { get; set; } = true;

        /// <summary>
        /// Gets or sets a value indicating whether web application threat detection (SQLi, XSS, Path Traversal) is enabled.
        /// </summary>
        public bool EnableThreatDetection { get; set; } = true;

        /// <summary>
        /// Gets or sets a value indicating whether cryptographic SHA-256 Merkle chaining is enabled.
        /// </summary>
        public bool EnableMerkleChaining { get; set; } = true;

        /// <summary>
        /// Gets or sets the WORM (Write Once Read Many) retention policy in days (default: 90 days as mandated by Thai Computer Crime Act Sec 26).
        /// </summary>
        public int WormRetentionDays { get; set; } = 90;

        /// <summary>
        /// Gets or sets the configured NTP server host or comma-separated pool recorded in audit metadata (default: 'pool.ntp.org'; does not execute an in-process NTP client sync).
        /// </summary>
        public string NtpServerHost { get; set; } = "pool.ntp.org";

        /// <summary>
        /// Gets or sets the local or mounted directory path where immutable log files are securely appended.
        /// </summary>
        public string StorageDirectory { get; set; } = "./tum_logs";

        /// <summary>A copy of these options writing to another directory (e.g. one tenant's ledger).</summary>
        public TumLogOptions WithStorageDirectory(string storageDirectory)
        {
            var copy = (TumLogOptions)MemberwiseClone();
            copy.StorageDirectory = storageDirectory;
            return copy;
        }

        /// <summary>
        /// Gets or sets how many of the most recent ledger entries are returned to live feeds and dashboards.
        /// The ledger files on disk always hold the full history; this only bounds RAM.
        /// <para>
        /// Memory sizing: the window is trimmed in batches, so up to 25% more entries (12,500 for the default
        /// 10,000) are retained between trims. Reads never return more than this value.
        /// </para>
        /// </summary>
        public int RecentEntryCacheSize { get; set; } = 10_000;

        /// <summary>
        /// Optional key (at least 32 bytes) for HMAC-SHA256 ledger hashing (hash v3). When set, new entries are keyed,
        /// so someone who can rewrite the ledger files but does not hold the key cannot recompute a valid chain.
        /// Keep it outside the ledger host's write path (secret store / KMS / HSM). Null keeps unkeyed SHA-256 (v2).
        /// </summary>
        public byte[]? LedgerHmacKey { get; set; }

        /// <summary>
        /// Optional trusted minimum <see cref="TumLogEntry.HashVersion"/> enforced during recovery, verification,
        /// compliance export, and replay (for example, <c>3</c> to require HMAC-SHA256 entries across the entire
        /// ledger). Configured outside the ledger directory so writable ledger files cannot downgrade policy.
        /// </summary>
        public int? MinimumHashVersion { get; set; }

        /// <summary>
        /// Gets or sets the capacity of the high-speed lock-free ring buffer channel.
        /// </summary>
        public int ChannelBufferCapacity { get; set; } = 50000;

        /// <summary>
        /// Gets or sets the real-time threat defense operating mode ('AuditOnly', 'ActiveBlock', 'Disabled').
        /// Defaults to <see cref="ThreatDefenseMode.AuditOnly"/> to ensure zero disruption to business workflows.
        /// </summary>
        public ThreatDefenseMode DefenseMode { get; set; } = ThreatDefenseMode.AuditOnly;

        /// <summary>
        /// Gets or sets a value indicating whether egress HTTP response bodies are scanned to prevent outbound PII and secret leaks.
        /// </summary>
        public bool ScanOutboundResponses { get; set; } = true;

        /// <summary>
        /// Gets or sets a value indicating whether internal database syntax errors and stack traces in response bodies are suppressed.
        /// </summary>
        public bool MaskOutboundStackTraces { get; set; } = true;

        /// <summary>
        /// Gets or sets the maximum character length for event names under the ISO 27001 standard taxonomy (default: 32).
        /// </summary>
        public int MaxEventNameLength { get; set; } = StandardEventAction.DefaultMaxEventNameLength;

        /// <summary>
        /// Gets or sets a value indicating whether endpoints and their PII exposure profiles should be automatically cataloged.
        /// </summary>
        public bool TrackEndpointProfiles { get; set; } = true;

        /// <summary>
        /// Gets or sets the list of configured destination sinks (Local WORM, Syslog RFC 5424, OpenSearch, S3, ClickHouse, DuckDB).
        /// </summary>
        public List<LogDestinationConfig> Destinations { get; set; } =
            new List<LogDestinationConfig>
            {
                new LogDestinationConfig { SinkType = StorageSinkType.LocalWormFile, IsEnabled = true }
            };

        /// <summary>
        /// Adds ClickHouse columnar storage destination sink.
        /// </summary>
        public TumLogOptions AddClickHouseSink(string endpointUri = "http://localhost:8123", string database = "tum_siem", string table = "tum_security_logs")
        {
            Destinations.Add(new LogDestinationConfig
            {
                SinkType = StorageSinkType.ClickHouseColumnar,
                EndpointUri = endpointUri,
                TargetName = $"{database}.{table}",
                IsEnabled = true
            });
            return this;
        }

        /// <summary>
        /// Adds embedded DuckDB columnar storage destination sink.
        /// </summary>
        public TumLogOptions AddDuckDbSink(string databasePath = "tum_siem_edge.duckdb", string table = "tum_security_logs")
        {
            Destinations.Add(new LogDestinationConfig
            {
                SinkType = StorageSinkType.DuckDbEmbedded,
                EndpointUri = databasePath,
                TargetName = table,
                IsEnabled = true
            });
            return this;
        }
    }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Query;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Adapters.ClickHouse
{
    /// <summary>
    /// Disk capacity metrics reported by ClickHouse <c>system.disks</c>.
    /// </summary>
    public sealed record ClickHouseDiskUsageInfo(
        string DiskName,
        long FreeBytes,
        long TotalBytes,
        double UsedPercent);

    public sealed class ClickHouseLogRow
    {
        [JsonPropertyName("log_id")]
        public string LogId { get; set; } = string.Empty;

        [JsonPropertyName("timestamp")]
        public string Timestamp { get; set; } = string.Empty;

        [JsonPropertyName("event_name")]
        public string EventName { get; set; } = string.Empty;

        [JsonPropertyName("category")]
        public string Category { get; set; } = string.Empty;

        [JsonPropertyName("severity")]
        public string Severity { get; set; } = string.Empty;

        [JsonPropertyName("application_name")]
        public string ApplicationName { get; set; } = string.Empty;

        [JsonPropertyName("environment")]
        public string Environment { get; set; } = string.Empty;

        [JsonPropertyName("user_id")]
        public string? UserId { get; set; }

        [JsonPropertyName("client_ip")]
        public string ClientIp { get; set; } = string.Empty;

        [JsonPropertyName("request_path")]
        public string? RequestPath { get; set; }

        [JsonPropertyName("http_method")]
        public string? HttpMethod { get; set; }

        [JsonPropertyName("status_code")]
        public int? StatusCode { get; set; }

        [JsonPropertyName("execution_duration_ms")]
        public double ExecutionDurationMs { get; set; }

        [JsonPropertyName("payload_sanitized")]
        public string PayloadSanitized { get; set; } = string.Empty;

        [JsonPropertyName("pii_redacted_count")]
        public int PiiRedactedCount { get; set; }

        [JsonPropertyName("tamper_proof_hash")]
        public string TamperProofHash { get; set; } = string.Empty;

        [JsonPropertyName("previous_entry_hash")]
        public string PreviousEntryHash { get; set; } = string.Empty;

        [JsonPropertyName("merkle_root")]
        public string MerkleRoot { get; set; } = string.Empty;

        [JsonPropertyName("correlation_id")]
        public string CorrelationId { get; set; } = string.Empty;

        [JsonPropertyName("standard_action")]
        public string StandardAction { get; set; } = string.Empty;

        [JsonPropertyName("defense_mode")]
        public string DefenseMode { get; set; } = string.Empty;

        [JsonPropertyName("compliance_flags")]
        public uint ComplianceFlags { get; set; }

        /// <summary><c>TumLogEntry.Attributes</c> as a <c>Map(String, String)</c>; empty when the entry has none.</summary>
        [JsonPropertyName("attributes")]
        public Dictionary<string, string> Attributes { get; set; } = new();
    }
    /// <summary>
    /// High-throughput Columnar Storage Adapter streaming audit and threat logs to ClickHouse MergeTree tables.
    /// Engineered for .NET 8/10 AOT, zero-allocation buffering, and high-EPS ingestion.
    /// </summary>
    public class ClickHouseSinkAdapter : IColumnarSinkAdapter, ILogQueryStore
    {
        private const string SelectColumns =
            "log_id, timestamp, event_name, category, severity, application_name, environment, user_id, client_ip, " +
            "request_path, http_method, status_code, execution_duration_ms, payload_sanitized, pii_redacted_count, " +
            "tamper_proof_hash, previous_entry_hash, merkle_root, correlation_id, standard_action, defense_mode, compliance_flags, attributes";

        private const string ClickHouseTimestampFormat = "yyyy-MM-dd HH:mm:ss.fff";

        private const string UtcTimestampType = "DateTime64(3, 'UTC')";

        private readonly ClickHouseSinkOptions _options;
        private readonly HttpClient _httpClient;
        private readonly bool _ownsHttpClient;
        private readonly ILogger<ClickHouseSinkAdapter> _logger;
        private bool _isInitialized;

        // TS-124: a crowd of consoles on the same view sends the same query. Identical queries arriving within
        // RecentQueryTtl of each other share one ClickHouse round trip, so a result is at most that much older than the ask.
        private static readonly TimeSpan RecentQueryTtl = TimeSpan.FromSeconds(1);
        private readonly object _recentLock = new();
        private readonly Dictionary<string, SharedQuery> _recentQueries = new(StringComparer.Ordinal);

        /// <summary>One ClickHouse round trip shared by every caller that asked the same query while it was recent.</summary>
        private sealed class SharedQuery(DateTime expires)
        {
            public DateTime Expires { get; } = expires;

            /// <summary>Cancelled when every caller has given up, so nobody's query keeps a slot busy.</summary>
            public CancellationTokenSource Abandoned { get; } = new();

            public Task<EventQueryResult> Result { get; set; } = null!;

            public int Waiters { get; set; }   // guarded by _recentLock
        }

        // Distinct queries beyond this wait for a slot instead of piling FINAL scans onto ClickHouse until it runs out of
        // memory. One adapter serves one tenant's table.
        // ponytail: fixed; make it configurable if one ClickHouse serves many busy tenants.
        private const int MaxConcurrentQueries = 8;
        private readonly SemaphoreSlim _querySlots = new(MaxConcurrentQueries);

        /// <inheritdoc />
        public StorageSinkType SinkType => StorageSinkType.ClickHouseColumnar;

        /// <inheritdoc />
        public bool IsEnabled => _options.IsEnabled;

        /// <summary>
        /// Initializes a new instance of the <see cref="ClickHouseSinkAdapter"/> class.
        /// </summary>
        /// <param name="options">Configuration options.</param>
        /// <param name="httpClient">Optional pre-configured HttpClient instance.</param>
        /// <param name="logger">Optional logger instance.</param>
        public ClickHouseSinkAdapter(
            ClickHouseSinkOptions? options = null,
            HttpClient? httpClient = null,
            ILogger<ClickHouseSinkAdapter>? logger = null)
        {
            _options = options ?? new ClickHouseSinkOptions();
            _logger = logger ?? NullLogger<ClickHouseSinkAdapter>.Instance;

            // Database and table names are interpolated into SQL (identifiers cannot be bound as parameters),
            // so reject anything that is not a plain identifier at construction time.
            ValidateIdentifier(_options.Database, nameof(_options.Database));
            ValidateIdentifier(_options.TableName, nameof(_options.TableName));

            if (_options.IsEnabled)
            {
                ValidateTransportSecurity(_options);
            }

            if (httpClient != null)
            {
                _httpClient = httpClient;
                _ownsHttpClient = false;
            }
            else if (_options.CustomHttpMessageHandler != null)
            {
                _httpClient = new HttpClient(_options.CustomHttpMessageHandler);
                _ownsHttpClient = true;
            }
            else
            {
                _httpClient = new HttpClient();
                _ownsHttpClient = true;
            }

            if (!string.IsNullOrEmpty(_options.Username) && !string.IsNullOrEmpty(_options.Password))
            {
                var authBytes = Encoding.UTF8.GetBytes($"{_options.Username}:{_options.Password}");
                _httpClient.DefaultRequestHeaders.Authorization =
                    new AuthenticationHeaderValue("Basic", Convert.ToBase64String(authBytes));
            }
        }

        /// <inheritdoc />
        public async Task InitializeAsync(CancellationToken cancellationToken = default)
        {
            if (!_options.IsEnabled)
            {
                return;
            }

            if (_isInitialized)
            {
                return;
            }

            if (!_options.AutoCreateSchema)
            {
                _isInitialized = true;
                return;
            }

            try
            {
                ValidateTransportSecurity(_options);
                string endpoint = _options.EndpointUri.TrimEnd('/');

                // 1. Ensure Database Exists
                string createDbSql = $"CREATE DATABASE IF NOT EXISTS {_options.Database};";
                using var dbContent = new StringContent(createDbSql, Encoding.UTF8, "text/plain");
                var dbResponse = await _httpClient.PostAsync($"{endpoint}/", dbContent, cancellationToken).ConfigureAwait(false);
                dbResponse.EnsureSuccessStatusCode();

                // 2. Ensure Table Exists
                string createTableSql = GetSchemaDefinitionSql();
                using var tableContent = new StringContent(createTableSql, Encoding.UTF8, "text/plain");
                var tableResponse = await _httpClient.PostAsync($"{endpoint}/", tableContent, cancellationToken).ConfigureAwait(false);
                tableResponse.EnsureSuccessStatusCode();

                // 3. Tables created before structured attributes existed gain the column (no-op when present).
                using var migrateContent = new StringContent(GetAttributesMigrationSql(), Encoding.UTF8, "text/plain");
                var migrateResponse = await _httpClient.PostAsync($"{endpoint}/", migrateContent, cancellationToken).ConfigureAwait(false);
                migrateResponse.EnsureSuccessStatusCode();

                using var indexContent = new StringContent(GetPayloadIndexMigrationSql(), Encoding.UTF8, "text/plain");
                var indexResponse = await _httpClient.PostAsync($"{endpoint}/", indexContent, cancellationToken).ConfigureAwait(false);
                indexResponse.EnsureSuccessStatusCode();

                using var skipIndexContent = new StringContent(GetSelectiveSkipIndexesMigrationSql(), Encoding.UTF8, "text/plain");
                var skipIndexResponse = await _httpClient.PostAsync($"{endpoint}/", skipIndexContent, cancellationToken).ConfigureAwait(false);
                skipIndexResponse.EnsureSuccessStatusCode();

                await ExecuteRetentionMigrationAsync(endpoint, cancellationToken).ConfigureAwait(false);

                _isInitialized = true;
                _logger.LogInformation("ClickHouse table '{Database}.{TableName}' successfully initialized",
                    _options.Database, _options.TableName);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to auto-create ClickHouse schema at {Endpoint}: {Message}",
                    _options.EndpointUri, ex.Message);
                throw;
            }
        }

        /// <summary>Maximum number of events accepted in a single <see cref="IngestBatchAsync"/> call.</summary>
        public const int MaxBatchSize = 100_000;

        /// <inheritdoc />
        public async Task<int> IngestBatchAsync(IReadOnlyList<TumLogEntry> batch, CancellationToken cancellationToken = default)
        {
            if (batch == null || batch.Count == 0 || !_options.IsEnabled)
            {
                return 0;
            }

            int count = batch.Count;
            if (count > MaxBatchSize)
            {
                throw new ArgumentOutOfRangeException(nameof(batch), count,
                    $"Batch size {count} exceeds maximum allowed ({MaxBatchSize}).");
            }

            // ClickHouse rejects a single INSERT spanning > max_partitions_per_insert_block (default 100)
            // when PARTITION BY toYYYYMMDD(timestamp) is active. Split into chunks of <= 50 distinct UTC days
            // only when needed so normal single-day/multi-day batches still execute as one INSERT.
            const int maxDaysPerInsert = 50;
            var distinctDays = new HashSet<DateTime>();
            var chunk = new List<TumLogEntry>(count);

            for (int i = 0; i < count; i++)
            {
                var entry = batch[i];
                var day = entry.TimestampUtc.UtcDateTime.Date;
                if (!distinctDays.Contains(day) && distinctDays.Count >= maxDaysPerInsert)
                {
                    await InsertJsonEachRowAsync(_options.TableName, FormatJsonEachRowPayload(chunk), cancellationToken: cancellationToken).ConfigureAwait(false);
                    chunk.Clear();
                    distinctDays.Clear();
                }

                distinctDays.Add(day);
                chunk.Add(entry);
            }

            if (chunk.Count > 0)
            {
                await InsertJsonEachRowAsync(_options.TableName, FormatJsonEachRowPayload(chunk), cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            return count;
        }

        /// <summary>The configured database (tables beside the log table live here).</summary>
        public string Database => _options.Database;

        /// <summary>Whether this adapter may create and alter tables; false means they are provisioned by the operator.</summary>
        public bool AutoCreateSchema => _options.AutoCreateSchema;

        /// <summary>
        /// Inserts JSONEachRow <paramref name="rows"/> into <paramref name="table"/> of the configured database.
        /// </summary>
        public Task InsertJsonEachRowAsync(string table, string rows, CancellationToken cancellationToken)
            => InsertJsonEachRowAsync(table, rows, null, cancellationToken);

        /// <summary>
        /// Inserts JSONEachRow <paramref name="rows"/> into <paramref name="table"/> of the configured database. With a
        /// <paramref name="deduplicationToken"/>, a retry of an insert ClickHouse already committed is dropped (the table
        /// needs a deduplication window).
        /// </summary>
        public async Task InsertJsonEachRowAsync(string table, string rows, string? deduplicationToken = null, CancellationToken cancellationToken = default)
        {
            ValidateIdentifier(table, nameof(table));
            ValidateTransportSecurity(_options);
            string insertQuery = $"INSERT INTO {_options.Database}.{table} FORMAT JSONEachRow";
            string requestUrl = $"{_options.EndpointUri.TrimEnd('/')}/?query={Uri.EscapeDataString(insertQuery)}&max_partitions_per_insert_block=1000" +
                (deduplicationToken == null ? string.Empty : $"&insert_deduplication_token={Uri.EscapeDataString(deduplicationToken)}");

            using var content = new StringContent(rows, Encoding.UTF8, "application/json");
            var response = await _httpClient.PostAsync(requestUrl, content, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                string errorBody = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                _logger.LogError("ClickHouse bulk ingestion into {Table} failed with status {StatusCode}: {ErrorBody}",
                    table, response.StatusCode, errorBody);
                throw new ClickHouseRequestException(response.StatusCode, ClickHouseRequestException.ErrorCodeOf(response, errorBody),
                    $"ClickHouse batch insertion error ({response.StatusCode}): {errorBody}");
            }
        }

        /// <summary>Runs one statement (DDL from code, never user input) against the configured endpoint.</summary>
        public async Task ExecuteAsync(string sql, CancellationToken cancellationToken = default)
        {
            ValidateTransportSecurity(_options);
            using var content = new StringContent(sql, Encoding.UTF8, "text/plain");
            var response = await _httpClient.PostAsync($"{_options.EndpointUri.TrimEnd('/')}/", content, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
        }

        private static readonly char[] LineSeparators = ['\r', '\n'];

        /// <summary>Lists table names in <paramref name="database"/> starting with <paramref name="prefix"/>.</summary>
        public async Task<IReadOnlyList<string>> ListTablesAsync(string database, string prefix, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(database);
            ArgumentNullException.ThrowIfNull(prefix);

            const string sql = "SELECT name FROM system.tables WHERE database = {database:String} AND startsWith(name, {prefix:String}) FORMAT TabSeparatedRaw";
            var parameters = new[]
            {
                new ClickHouseQueryParameter("database", "String", database),
                new ClickHouseQueryParameter("prefix", "String", prefix)
            };
            var (body, _) = await SendQueryAsync(sql, parameters, cancellationToken).ConfigureAwait(false);
            return body.Split(LineSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        }

        /// <summary>
        /// Queries ClickHouse <c>system.disks</c> for authentic disk space metrics (used by self-monitoring watermarks).
        /// </summary>
        public async Task<IReadOnlyList<ClickHouseDiskUsageInfo>> GetDiskUsageAsync(CancellationToken cancellationToken = default)
        {
            if (!_options.IsEnabled)
            {
                return Array.Empty<ClickHouseDiskUsageInfo>();
            }

            ValidateTransportSecurity(_options);
            const string sql = "SELECT name, free_space, total_space FROM system.disks FORMAT TabSeparatedRaw";
            using var content = new StringContent(sql, Encoding.UTF8, "text/plain");
            using var response = await _httpClient.PostAsync($"{_options.EndpointUri.TrimEnd('/')}/", content, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return ParseSystemDisksTsv(body);
        }

        /// <summary>Parses <c>SELECT name, free_space, total_space FROM system.disks FORMAT TabSeparatedRaw</c> output.</summary>
        public static IReadOnlyList<ClickHouseDiskUsageInfo> ParseSystemDisksTsv(string body)
        {
            if (string.IsNullOrWhiteSpace(body))
            {
                return Array.Empty<ClickHouseDiskUsageInfo>();
            }

            var results = new List<ClickHouseDiskUsageInfo>();
            string[] lines = body.Split(LineSeparators, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                string[] cols = line.Split('\t');
                if (cols.Length < 3)
                {
                    continue;
                }

                string name = cols[0].Trim();
                if (string.IsNullOrEmpty(name))
                {
                    continue;
                }

                if (!long.TryParse(cols[1].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long freeBytes) ||
                    !long.TryParse(cols[2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long totalBytes) ||
                    totalBytes <= 0 ||
                    freeBytes < 0)
                {
                    continue;
                }

                long clampedFree = Math.Min(freeBytes, totalBytes);
                double usedPct = Math.Round((double)(totalBytes - clampedFree) / totalBytes * 100.0, 1);
                results.Add(new ClickHouseDiskUsageInfo(name, clampedFree, totalBytes, usedPct));
            }

            return results;
        }

        /// <inheritdoc />
        public async Task TruncateAsync(CancellationToken cancellationToken = default)
        {
            if (!_options.IsEnabled)
            {
                return;
            }

            ValidateTransportSecurity(_options);
            string endpoint = _options.EndpointUri.TrimEnd('/');
            string sql = $"TRUNCATE TABLE IF EXISTS {_options.Database}.{_options.TableName}";
            using var content = new StringContent(sql, Encoding.UTF8, "text/plain");
            using var response = await _httpClient.PostAsync($"{endpoint}/", content, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                string errorBody = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                throw new HttpRequestException($"ClickHouse truncate failed ({response.StatusCode}): {errorBody}");
            }

            _logger.LogWarning("Truncated ClickHouse table '{Database}.{TableName}' (ledger purge).", _options.Database, _options.TableName);
        }

        /// <inheritdoc />
        /// <remarks>
        /// ReplacingMergeTree keyed on (timestamp, log_id): the table is a projection of the WORM ledger, and
        /// a batch re-sent after a crash (between insert and checkpoint) collapses to one row per entry on merge.
        /// </remarks>
        public string GetSchemaDefinitionSql()
            => BuildSchemaDefinitionSql(_options.Database, _options.TableName, _options.RetentionDays);

        /// <summary>
        /// Builds the canonical ClickHouse <c>tum_events</c> DDL shared by runtime initialization and
        /// deployment bundle generation so schema, skip indexes, partitioning, and sort key never drift.
        /// </summary>
        public static string BuildSchemaDefinitionSql(
            string database,
            string tableName,
            int retentionDays,
            string? onClusterClause = null,
            string? engineClause = null,
            string? settingsClause = null)
        {
            string cluster = string.IsNullOrWhiteSpace(onClusterClause) ? string.Empty : $" {onClusterClause.Trim()}";
            string engine = string.IsNullOrWhiteSpace(engineClause) ? "ReplacingMergeTree()" : engineClause.Trim();
            string ttlClause = retentionDays > 0
                ? $"\nTTL toDateTime(timestamp) + INTERVAL {Math.Max(90, retentionDays)} DAY DELETE"
                : string.Empty;
            string settings = string.IsNullOrWhiteSpace(settingsClause) ? string.Empty : $"\n{settingsClause.Trim()}";

            return $@"CREATE TABLE IF NOT EXISTS {database}.{tableName}{cluster} (
    log_id String,
    timestamp DateTime64(3, 'UTC'),
    event_name LowCardinality(String),
    category LowCardinality(String),
    severity LowCardinality(String),
    application_name LowCardinality(String),
    environment LowCardinality(String),
    user_id Nullable(String),
    client_ip String,
    request_path Nullable(String),
    http_method LowCardinality(Nullable(String)),
    status_code Nullable(Int32),
    execution_duration_ms Float64,
    payload_sanitized String,
    pii_redacted_count UInt32,
    tamper_proof_hash FixedString(64),
    previous_entry_hash FixedString(64),
    merkle_root FixedString(64),
    correlation_id String,
    standard_action LowCardinality(String),
    defense_mode LowCardinality(String),
    compliance_flags UInt32,
    attributes Map(String, String),
    INDEX payload_ngram lowerUTF8(payload_sanitized) TYPE ngrambf_v1(3, 65536, 3, 0) GRANULARITY 4,
    INDEX idx_client_ip lowerUTF8(client_ip) TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4,
    INDEX idx_user_id lowerUTF8(ifNull(user_id, '')) TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4,
    INDEX idx_correlation_id correlation_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_event_name_ngram lowerUTF8(event_name) TYPE ngrambf_v1(3, 8192, 2, 0) GRANULARITY 4,
    INDEX idx_request_path_ngram lowerUTF8(ifNull(request_path, '')) TYPE ngrambf_v1(3, 16384, 2, 0) GRANULARITY 4
) ENGINE = {engine}
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (timestamp, log_id){ttlClause}{settings};";
        }

        /// <summary>Adds the <c>attributes</c> column to a table created by an earlier version.</summary>
        public string GetAttributesMigrationSql()
            => $"ALTER TABLE {_options.Database}.{_options.TableName} ADD COLUMN IF NOT EXISTS attributes Map(String, String);";

        /// <summary>
        /// Adds the 3-gram bloom-filter skip index on <c>lowerUTF8(payload_sanitized)</c> (the form payload predicates use,
        /// so a case-insensitive substring hunt can use it) to a table created by an earlier version,
        /// so hunt queries with substring terms skip granules instead of scanning every payload. It covers parts written
        /// from now on; <c>MATERIALIZE INDEX</c> builds it for older parts and is left to the operator (it rewrites data).
        /// </summary>
        public string GetPayloadIndexMigrationSql()
            => $"ALTER TABLE {_options.Database}.{_options.TableName} ADD INDEX IF NOT EXISTS payload_ngram lowerUTF8(payload_sanitized) TYPE ngrambf_v1(3, 65536, 3, 0) GRANULARITY 4;";

        /// <summary>
        /// Idempotent <c>ALTER TABLE ... ADD INDEX IF NOT EXISTS</c> statement for the selective skip indexes
        /// (<c>client_ip</c>, <c>user_id</c>, <c>correlation_id</c>, <c>event_name</c>, <c>request_path</c>).
        /// </summary>
        public string GetSelectiveSkipIndexesMigrationSql()
        {
            string target = $"{_options.Database}.{_options.TableName}";
            return $"ALTER TABLE {target} " +
                   "ADD INDEX IF NOT EXISTS idx_client_ip lowerUTF8(client_ip) TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4, " +
                   "ADD INDEX IF NOT EXISTS idx_user_id lowerUTF8(ifNull(user_id, '')) TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4, " +
                   "ADD INDEX IF NOT EXISTS idx_correlation_id correlation_id TYPE bloom_filter(0.01) GRANULARITY 4, " +
                   "ADD INDEX IF NOT EXISTS idx_event_name_ngram lowerUTF8(event_name) TYPE ngrambf_v1(3, 8192, 2, 0) GRANULARITY 4, " +
                   "ADD INDEX IF NOT EXISTS idx_request_path_ngram lowerUTF8(ifNull(request_path, '')) TYPE ngrambf_v1(3, 16384, 2, 0) GRANULARITY 4;";
        }

        /// <summary>Updates the table-level TTL on an existing ClickHouse table to match <see cref="ClickHouseSinkOptions.RetentionDays"/>.</summary>
        public string GetRetentionMigrationSql()
            => _options.RetentionDays > 0
                ? $"ALTER TABLE {_options.Database}.{_options.TableName} MODIFY TTL toDateTime(timestamp) + INTERVAL {Math.Max(90, _options.RetentionDays)} DAY DELETE;"
                : $"ALTER TABLE {_options.Database}.{_options.TableName} REMOVE TTL;";

        /// <summary>
        /// Updates <see cref="ClickHouseSinkOptions.RetentionDays"/> at runtime and issues
        /// <c>ALTER TABLE ... MODIFY TTL</c> (or <c>REMOVE TTL</c> when 0) against ClickHouse.
        /// </summary>
        public async Task UpdateRetentionDaysAsync(int retentionDays, CancellationToken cancellationToken = default)
        {
            if (retentionDays < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(retentionDays), "RetentionDays must be >= 0.");
            }

            _options.RetentionDays = retentionDays;
            if (string.IsNullOrWhiteSpace(_options.EndpointUri))
            {
                return;
            }

            ValidateTransportSecurity(_options);
            string endpoint = _options.EndpointUri.TrimEnd('/');
            await ExecuteRetentionMigrationAsync(endpoint, cancellationToken).ConfigureAwait(false);
            _logger.LogInformation(
                "Updated ClickHouse table '{Database}.{TableName}' TTL to {RetentionDays} days.",
                _options.Database,
                _options.TableName,
                retentionDays > 0 ? Math.Max(90, retentionDays) : 0);
        }

        private async Task ExecuteRetentionMigrationAsync(string endpoint, CancellationToken cancellationToken)
        {
            using var ttlContent = new StringContent(GetRetentionMigrationSql(), Encoding.UTF8, "text/plain");
            var ttlResponse = await _httpClient.PostAsync($"{endpoint}/", ttlContent, cancellationToken).ConfigureAwait(false);
            if (!ttlResponse.IsSuccessStatusCode)
            {
                string ttlError = await ttlResponse.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                bool noExistingTtl = _options.RetentionDays <= 0 &&
                    (ttlError.Contains("Table doesn't have any table TTL expression", StringComparison.OrdinalIgnoreCase) ||
                     ttlError.Contains("There is no TTL in table", StringComparison.OrdinalIgnoreCase));
                if (!noExistingTtl)
                {
                    ttlResponse.EnsureSuccessStatusCode();
                }
            }
        }

        /// <summary>
        /// Formats a batch of log entries into newline-delimited ClickHouse JSONEachRow format
        /// with snake_case column names matching <see cref="GetSchemaDefinitionSql"/>.
        /// </summary>
        /// <param name="batch">The entries to format.</param>
        /// <returns>Newline-delimited JSON payload.</returns>
        public static string FormatJsonEachRowPayload(IReadOnlyList<TumLogEntry> batch)
        {
            var sb = new StringBuilder(batch.Count * 256);
            for (int i = 0; i < batch.Count; i++)
            {
                var entry = batch[i];
                var row = new ClickHouseLogRow
                {
                    LogId = entry.LogId,
                    Timestamp = entry.TimestampUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
                    EventName = entry.EventName,
                    Category = entry.Category.ToString(),
                    Severity = entry.Severity,
                    ApplicationName = entry.ApplicationName,
                    Environment = entry.Environment,
                    UserId = entry.UserId,
                    ClientIp = entry.ClientIp,
                    RequestPath = entry.RequestPath,
                    HttpMethod = entry.HttpMethod,
                    StatusCode = entry.StatusCode,
                    ExecutionDurationMs = entry.ExecutionDurationMs,
                    PayloadSanitized = entry.PayloadSanitized,
                    PiiRedactedCount = entry.PiiRedactedCount,
                    TamperProofHash = entry.TamperProofHash,
                    PreviousEntryHash = entry.PreviousEntryHash,
                    MerkleRoot = entry.MerkleRoot,
                    CorrelationId = entry.CorrelationId,
                    StandardAction = entry.StandardAction,
                    DefenseMode = entry.DefenseModeApplied.ToString(),
                    ComplianceFlags = (uint)entry.ComplianceFlags,
                    Attributes = entry.Attributes ?? new Dictionary<string, string>()
                };
                string json = JsonSerializer.Serialize(row, TumLogJsonSerializerContext.Default.ClickHouseLogRow);
                sb.Append(json).Append('\n');
            }
            return sb.ToString();
        }

        /// <inheritdoc />
        /// <summary>
        /// Executes an event query in ClickHouse. User input reaches the server only as bound
        /// <c>param_*</c> values; the SQL text contains placeholders, validated identifiers and integers.
        /// </summary>
        /// <exception cref="LogStoreUnavailableException">ClickHouse is disabled, unreachable, or returned an error.</exception>
        public async Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);
            if (!_options.IsEnabled)
            {
                throw new LogStoreUnavailableException("ClickHouse log store is disabled.");
            }

            if (!_isInitialized)
            {
                // A query can arrive before the replicator has created the table (the hunt worker's first pass at
                // start-up, TS-147); ClickHouse would answer 404. Creating it here is idempotent (IF NOT EXISTS).
                try
                {
                    await InitializeAsync(cancellationToken).ConfigureAwait(false);
                }
                // Only the caller's own cancellation passes through: HttpClient reports its timeout as a cancellation too.
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    throw new LogStoreUnavailableException("ClickHouse schema is not ready.", ex);
                }
            }

            string key = BuildSharedQueryKey(request);

            SharedQuery shared;
            lock (_recentLock)
            {
                DateTime now = DateTime.UtcNow;
                // Join only a query started less than RecentQueryTtl ago, finished or not: a slow query does not hand a later
                // caller a read that began long before it asked.
                if (!_recentQueries.TryGetValue(key, out shared!) ||
                    shared.Result.IsFaulted || shared.Result.IsCanceled || shared.Expires <= now)
                {
                    // Not tied to any one caller's token: one caller giving up must not fail the others.
                    shared = new SharedQuery(now + RecentQueryTtl);
                    shared.Result = RunQueryAsync(request, shared.Abandoned.Token);
                    _recentQueries[key] = shared;
                    _ = ForgetWhenStaleAsync(key, shared);
                }

                shared.Waiters++;
            }

            EventQueryResult result;
            try
            {
                result = await shared.Result.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                lock (_recentLock)
                {
                    // Last caller gone before the answer: cancel it (as the caller's own token used to) and do not reuse it.
                    if (--shared.Waiters == 0 && !shared.Result.IsCompleted)
                    {
                        shared.Abandoned.Cancel();
                        if (_recentQueries.TryGetValue(key, out var current) && ReferenceEquals(current, shared))
                        {
                            _recentQueries.Remove(key);
                        }
                    }
                }
            }

            // Callers may adjust the result (ReplicationTailLogQueryStore merges the ledger tail in): each gets its own copy.
            return new EventQueryResult
            {
                QueryExecuted = result.QueryExecuted,
                TotalScanned = result.TotalScanned,
                TotalMatched = result.TotalMatched,
                ExecutionDurationMs = result.ExecutionDurationMs,
                Items = new List<TumLogEntry>(result.Items),
                TranslatedSqlWhere = result.TranslatedSqlWhere,
                Backend = result.Backend
            };
        }

        /// <summary>Drops a shared result once it is older than <see cref="RecentQueryTtl"/>, so results never pile up.</summary>
        private async Task ForgetWhenStaleAsync(string key, SharedQuery shared)
        {
            try
            {
                await shared.Result.ConfigureAwait(false);
            }
            catch
            {
                // Failures reach the callers; this only observes them.
            }

            TimeSpan left = shared.Expires - DateTime.UtcNow;
            if (left > TimeSpan.Zero)
            {
                await Task.Delay(left).ConfigureAwait(false);
            }

            lock (_recentLock)
            {
                if (_recentQueries.TryGetValue(key, out var current) && ReferenceEquals(current, shared))
                {
                    _recentQueries.Remove(key);
                }
            }
        }

        // A shared query outlives a caller that gave up on it while others still wait; this bounds how long it can run.
        private static readonly TimeSpan SharedQueryTimeout = TimeSpan.FromSeconds(30);

        internal static string BuildSharedQueryKey(EventQueryRequest request)
        {
            string logIdsKey = request.LogIds is null
                ? "<null>"
                : $"[{request.LogIds.Count}:{string.Join('\u001e', request.LogIds.Select(static id => $"{id.Length}:{id}"))}]";
            return string.Join('\u001f', request.Query, request.FromUtc?.UtcTicks, request.ToUtc?.UtcTicks, request.Category,
                request.Limit, request.Offset, logIdsKey);
        }

        private async Task<EventQueryResult> RunQueryAsync(EventQueryRequest request, CancellationToken abandoned)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(abandoned);
            limit.CancelAfter(SharedQueryTimeout);
            try
            {
                await _querySlots.WaitAsync(limit.Token).ConfigureAwait(false);
                try
                {
                    return await RunQueryCoreAsync(request, limit.Token).ConfigureAwait(false);
                }
                finally
                {
                    _querySlots.Release();
                }
            }
            catch (OperationCanceledException ex) when (limit.IsCancellationRequested && !abandoned.IsCancellationRequested)
            {
                throw new LogStoreUnavailableException("ClickHouse query timed out.", ex);
            }
        }

        private async Task<EventQueryResult> RunQueryCoreAsync(EventQueryRequest request, CancellationToken cancellationToken)
        {
            var sw = Stopwatch.StartNew();
            var filter = ClickHouseQueryTranslator.Translate(request.Query);
            var parameters = new List<ClickHouseQueryParameter>(filter.Parameters);
            var where = new StringBuilder(filter.Sql);

            // Explicit 'UTC' type: an untyped DateTime64 parameter is parsed in the server's time zone.
            // Stored timestamps have millisecond precision, so round the inclusive bounds inward
            // (lower up, upper down) to match the in-memory comparison exactly.
            if (request.FromUtc is { } from)
            {
                where.Append(" AND timestamp >= {r_from:" + UtcTimestampType + "}");
                parameters.Add(new ClickHouseQueryParameter("r_from", UtcTimestampType, FormatTimestamp(CeilingToMillisecond(from))));
            }

            if (request.ToUtc is { } to)
            {
                where.Append(" AND timestamp <= {r_to:" + UtcTimestampType + "}");
                parameters.Add(new ClickHouseQueryParameter("r_to", UtcTimestampType, FormatTimestamp(to)));
            }

            if (request.Category is { } category)
            {
                where.Append(" AND category = {r_category:String}");
                parameters.Add(new ClickHouseQueryParameter("r_category", "String", category.ToString()));
            }

            if (request.LogIds is { } logIds)
            {
                if (logIds.Count == 0)
                {
                    where.Append(" AND 0");
                }
                else
                {
                    where.Append(" AND log_id IN (");
                    for (int i = 0; i < logIds.Count; i++)
                    {
                        if (i > 0)
                        {
                            where.Append(", ");
                        }

                        string paramName = $"r_id_{i}";
                        where.Append('{').Append(paramName).Append(":String}");
                        parameters.Add(new ClickHouseQueryParameter(paramName, "String", logIds[i]));
                    }
                    where.Append(')');
                }
            }

            int limit = Math.Clamp(request.Limit, 1, 10_000);
            int offset = Math.Max(0, request.Offset);
            string table = $"{_options.Database}.{_options.TableName}";

            // A batch re-sent by the replicator after a crash stays visible twice until ReplacingMergeTree merges it. The
            // count collapses those with FINAL (cheap: it reads only the sort key).
            var (countBody, countSummaryRows) = await SendQueryAsync(
                $"SELECT count() FROM {table} FINAL WHERE {where} FORMAT TabSeparated", parameters, cancellationToken).ConfigureAwait(false);
            // The page collapses them with LIMIT 1 BY instead: a re-sent row is an identical ledger replay, so the page is the
            // same, but without FINAL ClickHouse reads in sort-key order and stops after the page instead of merging the whole
            // window (9M rows, 8 concurrent: p95 0.35 s instead of 11.7 s; TS-124). log_id breaks timestamp ties so pages are
            // stable across separate queries.
            var (rowsBody, _) = await SendQueryAsync(
                $"SELECT {SelectColumns} FROM {table} WHERE {where} ORDER BY timestamp DESC, log_id DESC LIMIT 1 BY timestamp, log_id LIMIT {limit} OFFSET {offset} FORMAT JSONEachRow",
                parameters, cancellationToken).ConfigureAwait(false);

            if (!long.TryParse(countBody.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long totalMatched))
            {
                throw new LogStoreUnavailableException("ClickHouse returned an unreadable count.");
            }

            var items = new List<TumLogEntry>();
            foreach (var line in rowsBody.Split('\n'))
            {
                if (line.Length == 0)
                {
                    continue;
                }

                // ClickHouse can answer 200 and then append an exception to a streamed body.
                ClickHouseLogRow? row;
                try
                {
                    row = JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.ClickHouseLogRow);
                }
                catch (JsonException ex)
                {
                    throw new LogStoreUnavailableException("ClickHouse returned a malformed result page.", ex);
                }

                items.Add(ToEntry(row ?? throw new LogStoreUnavailableException("ClickHouse returned an empty row.")));
            }

            sw.Stop();
            return new EventQueryResult
            {
                QueryExecuted = request.Query,
                TotalScanned = countSummaryRows,
                TotalMatched = totalMatched,
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds,
                Items = items,
                TranslatedSqlWhere = filter.ToDisplayString(),
                Backend = LogQueryBackends.ClickHouse
            };
        }

        private async Task<(string Body, long? ReadRows)> SendQueryAsync(
            string sql,
            IReadOnlyList<ClickHouseQueryParameter> parameters,
            CancellationToken cancellationToken)
        {
            ValidateTransportSecurity(_options);
            // readonly=1 also forbids per-query SETTINGS, so query tuning (use_skip_indexes_if_final for the payload
            // index under FINAL) lives in the server-side profile (10-tum-roles.sh), not in the SQL.
            // cancel_http_readonly_queries_on_client_close: when the adapter cancels a query (its last caller left, or the
            // 30 s cap), ClickHouse stops it too instead of finishing a scan nobody reads, so MaxConcurrentQueries also
            // bounds the server (TS-124). Allowed in the URL alongside readonly=1, which still forbids query SETTINGS.
            var url = new StringBuilder(_options.EndpointUri.TrimEnd('/')).Append("/?readonly=1&cancel_http_readonly_queries_on_client_close=1");
            foreach (var p in parameters)
            {
                url.Append("&param_").Append(p.Name).Append('=').Append(Uri.EscapeDataString(EscapeParameterValue(p.Value)));
            }

            try
            {
                using var content = new StringContent(sql, Encoding.UTF8, "text/plain");
                using var response = await _httpClient.PostAsync(url.ToString(), content, cancellationToken).ConfigureAwait(false);
                string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    // The error body can echo parameter values (user search terms), so it is not logged;
                    // ClickHouse's own system.query_log has the details for operators.
                    _logger.LogError("ClickHouse query failed with status {StatusCode}.", (int)response.StatusCode);
                    throw new LogStoreUnavailableException($"ClickHouse query failed ({(int)response.StatusCode}).");
                }

                return (body, ReadRowsFromSummary(response));
            }
            catch (HttpRequestException ex)
            {
                throw new LogStoreUnavailableException("ClickHouse is unreachable.", ex);
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new LogStoreUnavailableException("ClickHouse query timed out.", ex);
            }
        }

        /// <summary>Reads <c>read_rows</c> from the X-ClickHouse-Summary header, if present.</summary>
        private static long? ReadRowsFromSummary(HttpResponseMessage response)
        {
            if (!response.Headers.TryGetValues("X-ClickHouse-Summary", out var values))
            {
                return null;
            }

            foreach (var value in values)
            {
                try
                {
                    using var doc = JsonDocument.Parse(value);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                        doc.RootElement.TryGetProperty("read_rows", out var readRows) &&
                        long.TryParse(readRows.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long rows))
                    {
                        return rows;
                    }
                }
                catch (JsonException)
                {
                    // Diagnostics header only; a malformed value must not fail the query.
                }
            }

            return null;
        }

        private static string FormatTimestamp(DateTimeOffset value)
            => value.UtcDateTime.ToString(ClickHouseTimestampFormat, CultureInfo.InvariantCulture);

        /// <summary>Rounds up to the next whole millisecond (formatting already truncates, i.e. rounds down).</summary>
        private static DateTimeOffset CeilingToMillisecond(DateTimeOffset value)
        {
            long remainder = value.UtcTicks % TimeSpan.TicksPerMillisecond;
            return remainder == 0 ? value : value.AddTicks(TimeSpan.TicksPerMillisecond - remainder);
        }

        /// <summary>
        /// ClickHouse URL-decodes <c>param_*</c> values and then parses them in Escaped (TSV) format,
        /// where backslash starts an escape sequence and a raw tab/newline is invalid. Encode accordingly
        /// so the value arrives byte-for-byte (including the LIKE escapes added by the translator).
        /// </summary>
        public static string EscapeParameterValue(string value)
            => value.Replace("\\", "\\\\").Replace("\t", "\\t").Replace("\n", "\\n").Replace("\r", "\\r");

        /// <summary>
        /// Parses a stored timestamp in any <c>date_time_output_format</c> ClickHouse can be configured with:
        /// <c>simple</c> ("2026-11-28 10:15:30.123"), <c>iso</c> ("2026-11-28T10:15:30.123Z") or
        /// <c>unix_timestamp</c> ("1764324930.123"). Anything else is a store error, never a made-up date.
        /// </summary>
        public static DateTimeOffset ParseStoredTimestamp(string? value)
        {
            const DateTimeStyles Utc = DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal;
            if (!string.IsNullOrWhiteSpace(value))
            {
                if (DateTimeOffset.TryParseExact(value, ClickHouseTimestampFormat, CultureInfo.InvariantCulture, Utc, out var simple))
                {
                    return simple;
                }

                if (value.Contains('T') &&
                    DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, Utc, out var iso))
                {
                    return iso;
                }

                if (decimal.TryParse(value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var seconds))
                {
                    return DateTimeOffset.FromUnixTimeMilliseconds((long)decimal.Round(seconds * 1000m));
                }
            }

            throw new LogStoreUnavailableException("ClickHouse returned a timestamp in an unsupported format.");
        }

        private static TumLogEntry ToEntry(ClickHouseLogRow row) => new()
        {
            LogId = row.LogId,
            TimestampUtc = ParseStoredTimestamp(row.Timestamp),
            EventName = row.EventName,
            Category = Enum.TryParse<LogCategory>(row.Category, out var category) ? category : LogCategory.AuditTrail,
            Severity = row.Severity,
            ApplicationName = row.ApplicationName,
            Environment = row.Environment,
            UserId = row.UserId,
            ClientIp = row.ClientIp,
            RequestPath = row.RequestPath,
            HttpMethod = row.HttpMethod,
            StatusCode = row.StatusCode,
            ExecutionDurationMs = row.ExecutionDurationMs,
            PayloadSanitized = row.PayloadSanitized,
            PiiRedactedCount = row.PiiRedactedCount,
            TamperProofHash = row.TamperProofHash,
            PreviousEntryHash = row.PreviousEntryHash,
            MerkleRoot = row.MerkleRoot,
            CorrelationId = row.CorrelationId,
            StandardAction = row.StandardAction,
            DefenseModeApplied = Enum.TryParse<ThreatDefenseMode>(row.DefenseMode, out var mode) ? mode : ThreatDefenseMode.AuditOnly,
            ComplianceFlags = (ComplianceStandard)row.ComplianceFlags,
            Attributes = row.Attributes is { Count: > 0 } attributes ? new Dictionary<string, string>(attributes, StringComparer.OrdinalIgnoreCase) : null
        };

        private static void ValidateTransportSecurity(ClickHouseSinkOptions options)
        {
            bool hasCredentials = !string.IsNullOrEmpty(options.Username) || !string.IsNullOrEmpty(options.Password);
            if (!hasCredentials)
            {
                return;
            }

            if (!Uri.TryCreate(options.EndpointUri?.Trim(), UriKind.Absolute, out var uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                throw new InvalidOperationException("ClickHouse EndpointUri must be an absolute http(s) URL.");
            }

            if (uri.Scheme == Uri.UriSchemeHttps)
            {
                return;
            }

            bool isLoopback = uri.IsLoopback || (IPAddress.TryParse(uri.Host, out var ip) && IPAddress.IsLoopback(ip));
            if (isLoopback)
            {
                return;
            }

            if (!IsPrivateOrInClusterHost(uri.Host) || !options.AllowInsecureTransport)
            {
                throw new InvalidOperationException(
                    $"ClickHouse credentials cannot be sent over cleartext http:// to '{uri.Host}'. Use an https:// endpoint.");
            }
        }

        private static bool IsPrivateOrInClusterHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
            {
                return false;
            }

            if (IPAddress.TryParse(host, out var ip))
            {
                if (IPAddress.IsLoopback(ip))
                {
                    return true;
                }

                byte[] bytes = ip.GetAddressBytes();
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && bytes.Length == 4)
                {
                    return bytes[0] == 10 ||
                           (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                           (bytes[0] == 192 && bytes[1] == 168) ||
                           (bytes[0] == 169 && bytes[1] == 254);
                }

                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && bytes.Length == 16)
                {
                    return (bytes[0] & 0xfe) == 0xfc || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80);
                }

                return false;
            }

            return !host.Contains('.', StringComparison.Ordinal) ||
                   host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".svc.cluster.local", StringComparison.OrdinalIgnoreCase);
        }

        private static readonly Regex IdentifierRegex = new(
            @"^[A-Za-z_][A-Za-z0-9_]{0,127}$",
            RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(100));

        private static void ValidateIdentifier(string? value, string name)
        {
            if (string.IsNullOrWhiteSpace(value) || !IdentifierRegex.IsMatch(value))
            {
                throw new ArgumentException(
                    $"ClickHouse {name} '{value}' is invalid. Allowed format: ^[A-Za-z_][A-Za-z0-9_]{{0,127}}$.", name);
            }
        }

        public void Dispose()
        {
            if (_ownsHttpClient)
            {
                _httpClient.Dispose();
            }
            GC.SuppressFinalize(this);
        }

        /// <inheritdoc />
        public ValueTask DisposeAsync()
        {
            Dispose();
            GC.SuppressFinalize(this);
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>A ClickHouse HTTP error with its status and ClickHouse error code, so callers can tell a retryable failure from a rejection.</summary>
    public sealed class ClickHouseRequestException : HttpRequestException
    {
        // Data errors: the same rows fail every time (parse and type errors).
        private static readonly HashSet<int> PermanentCodes = new() { 6, 26, 27, 38, 41, 53, 69, 70, 72, 117 };

        // Code 252 is both "too many partitions for single INSERT block" (the batch's shape: permanent) and "too many
        // parts" (merges lagging: transient, must be retried). Only the first message makes it permanent.
        private const int TooManyPartsOrPartitions = 252;
        private const string PartitionsPerBlockMessage = "partitions for single INSERT block";

        private readonly bool _blockShapeRejected;

        public ClickHouseRequestException(HttpStatusCode status, int? errorCode, string message)
            : base(message, null, status)
        {
            ErrorCode = errorCode;
            _blockShapeRejected = errorCode == TooManyPartsOrPartitions && message.Contains(PartitionsPerBlockMessage, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>The ClickHouse error code (X-ClickHouse-Exception-Code, else "Code: N" in the body), when known.</summary>
        public int? ErrorCode { get; }

        /// <summary>True when retrying the same request cannot succeed (a rejected batch must not block newer data).</summary>
        public bool IsPermanent => _blockShapeRejected || (ErrorCode is int code && PermanentCodes.Contains(code));

        /// <summary>Reads the error code from the response header or body.</summary>
        public static int? ErrorCodeOf(HttpResponseMessage response, string body)
        {
            if (response.Headers.TryGetValues("X-ClickHouse-Exception-Code", out var values) &&
                int.TryParse(values.FirstOrDefault(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int header))
            {
                return header;
            }

            var m = System.Text.RegularExpressions.Regex.Match(body ?? string.Empty, @"Code: (\d{1,5})\.", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromMilliseconds(100));
            return m.Success ? int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) : null;
        }
    }
}

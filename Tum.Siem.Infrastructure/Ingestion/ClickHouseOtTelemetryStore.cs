// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;

namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// OT samples into <c>ot_telemetry_metrics</c> (MergeTree, daily partitions, 90-day TTL, Delta/Gorilla + ZSTD codecs).
/// <para>
/// Delivery: an accepted sample is queued in memory (bounded), not persisted, until its batch is inserted (every second
/// or every <see cref="BatchSize"/> rows). A failed batch is retried unchanged, with the same rows and a deduplication
/// token, before newer samples are taken, so a batch ClickHouse committed but did not acknowledge is not counted
/// twice. A full buffer drops new samples and counts them. On stop, queued samples get <see cref="DrainTimeout"/> to be
/// written; whatever is still queued after that, or at a crash, is lost (samples have no ledger copy). Rows are ordered
/// by (device, metric, collector timestamp), not by arrival.
/// </para>
/// </summary>
public sealed class ClickHouseOtTelemetryStore : BackgroundService, IOtTelemetryStore
{
    /// <summary>The table name, beside the log table in the same database.</summary>
    public const string TableName = "ot_telemetry_metrics";

    /// <summary>Rows per insert.</summary>
    public const int BatchSize = 5000;

    /// <summary>The table TTL; older samples are refused at the door.</summary>
    public static readonly TimeSpan Retention = TimeSpan.FromDays(90);

    /// <summary>How far ahead of this clock a collector timestamp may be.</summary>
    public static readonly TimeSpan FutureSkew = TimeSpan.FromDays(1);

    /// <summary>How long the shutdown drain may keep inserting.</summary>
    public static readonly TimeSpan DrainTimeout = TimeSpan.FromSeconds(5);

    // ponytail: in-memory buffer, ~100k samples (minutes at fleet rate); a disk spool belongs to the collector (TS-77).
    private const int Capacity = 100_000;

    private readonly ClickHouseSinkAdapter _clickHouse;
    private readonly ILogger<ClickHouseOtTelemetryStore> _logger;
    private readonly int _retentionDays;
    private readonly Channel<TumLogEntry> _buffer = Channel.CreateBounded<TumLogEntry>(
        new BoundedChannelOptions(Capacity) { FullMode = BoundedChannelFullMode.Wait, SingleReader = true });
    private long _dropped;
    private readonly ITenantContext? _tenants;
    // The tenant of each queued sample, read when it was accepted (the request is gone by the time it is written).
    private readonly ConditionalWeakTable<TumLogEntry, string> _tenantOf = new();
    private readonly HashSet<string> _tenantTablesReady = new(StringComparer.Ordinal);
    // Single-tenant batches carved from dequeued windows, written in order (flush loop only). A batch whose tenant
    // table could not be created waits here, behind the others, until that table's retry time.
    private readonly List<List<TumLogEntry>> _ready = new();
    private readonly Dictionary<string, DateTimeOffset> _tableRetryAt = new(StringComparer.Ordinal);

    /// <summary>How long a tenant table whose CREATE failed is skipped before it is tried again.</summary>
    public static readonly TimeSpan TenantTableRetryDelay = TimeSpan.FromSeconds(30);

    /// <summary>Samples one tenant may have waiting for its table; older ones are dropped and counted beyond this.</summary>
    public const int MaxWaitingPerTenantTable = 10_000;

    public ClickHouseOtTelemetryStore(
        ClickHouseSinkAdapter clickHouse,
        ILogger<ClickHouseOtTelemetryStore> logger,
        ITenantContext? tenants = null,
        IOptions<ClickHouseStorageOptions>? clickHouseOptions = null)
    {
        _tenants = tenants;
        _clickHouse = clickHouse ?? throw new ArgumentNullException(nameof(clickHouse));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        int configured = clickHouseOptions?.Value?.OtTelemetryRetentionDays ?? 90;
        _retentionDays = configured > 0 ? configured : 90;
    }

    public TimeSpan EffectiveRetention => TimeSpan.FromDays(_retentionDays);

    /// <inheritdoc />
    public bool IsEnabled => _clickHouse.IsEnabled;

    /// <inheritdoc />
    public long DroppedSamples => Interlocked.Read(ref _dropped);

    /// <summary>Current number of OT telemetry samples buffered awaiting ClickHouse insertion.</summary>
    public int QueueDepth => _buffer.Reader.Count;

    /// <summary>Maximum number of OT telemetry samples the in-memory buffer holds.</summary>
    public int QueueCapacity => Capacity;

    /// <inheritdoc />
    public bool TryAppend(TumLogEntry sample)
    {
        // A timestamp the table cannot hold (past the TTL, or far in the future) would make its whole batch fail.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (sample.TimestampUtc < now - EffectiveRetention || sample.TimestampUtc > now + FutureSkew)
        {
            Interlocked.Increment(ref _dropped);
            return false;
        }

        string tenant = _tenants?.TenantId ?? TenantIds.Default;
        if (tenant != TenantIds.Default)
        {
            _tenantOf.AddOrUpdate(sample, tenant);
        }

        if (_buffer.Writer.TryWrite(sample))
        {
            return true;
        }

        if (Interlocked.Increment(ref _dropped) % 1000 == 1)
        {
            _logger.LogWarning("OT telemetry buffer full: {Dropped} samples dropped so far", DroppedSamples);
        }

        return false;
    }

    /// <summary>The table DDL for <paramref name="database"/>.</summary>
    public static string SchemaSql(string database, string table = TableName, int retentionDays = 90)
    {
        int safeDays = retentionDays > 0 ? retentionDays : 90;
        return $"""
        CREATE TABLE IF NOT EXISTS {database}.{table} (
            timestamp DateTime64(3, 'UTC') CODEC(Delta, ZSTD),
            facility_zone LowCardinality(String),
            device_id LowCardinality(String),
            protocol LowCardinality(String),
            src_ip String,
            dst_port UInt16,
            function_code LowCardinality(String),
            register_or_topic String,
            metric_name LowCardinality(String),
            metric_value Nullable(Float64) CODEC(Gorilla, ZSTD),
            log_id String CODEC(ZSTD)
        ) ENGINE = MergeTree
        PARTITION BY toDate(timestamp)
        ORDER BY (device_id, metric_name, timestamp)
        TTL toDateTime(timestamp) + INTERVAL {safeDays} DAY
        SETTINGS non_replicated_deduplication_window = 1000
        """;
    }

    /// <summary>One JSONEachRow line per sample; an unreadable value is written as null, never 0.</summary>
    public static string FormatRows(IEnumerable<TumLogEntry> samples)
    {
        using var stream = new MemoryStream();
        foreach (var s in samples)
        {
            using (var w = new Utf8JsonWriter(stream))
            {
                var a = s.Attributes ?? new Dictionary<string, string>();
                string Attr(string key) => a.TryGetValue(key, out var v) ? v : string.Empty;

                w.WriteStartObject();
                w.WriteString("timestamp", s.TimestampUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture));
                w.WriteString("facility_zone", Attr(OtFields.FacilityZone));
                w.WriteString("device_id", Attr(OtFields.DeviceId));
                w.WriteString("protocol", Attr(OtFields.Protocol));
                w.WriteString("src_ip", s.ClientIp ?? string.Empty);
                w.WriteNumber("dst_port", ushort.TryParse(Attr(TumLogAttributes.DestinationPort), NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) ? port : 0);
                w.WriteString("function_code", Attr(OtFields.FunctionCode));
                w.WriteString("register_or_topic", Attr(OtFields.RegisterOrTopic));
                w.WriteString("metric_name", Attr(OtFields.MetricName));
                if (double.TryParse(Attr(OtFields.MetricValue), NumberStyles.Float, CultureInfo.InvariantCulture, out double value) && double.IsFinite(value))
                {
                    w.WriteNumber("metric_value", value);
                }
                else
                {
                    w.WriteNull("metric_value");
                }

                w.WriteString("log_id", s.LogId);
                w.WriteEndObject();
            }

            stream.WriteByte((byte)'\n');
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var pending = new List<TumLogEntry>(BatchSize);
        bool schemaReady = false;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                // A ClickHouse outage at start-up must not stop the host: retry the DDL each tick, buffering meanwhile.
                schemaReady = schemaReady || await TryCreateSchemaAsync(stoppingToken).ConfigureAwait(false);
                if (schemaReady)
                {
                    await FlushOnceAsync(pending, stoppingToken).ConfigureAwait(false);
                }

                await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Stopping, possibly mid-insert: fall through to the drain (the interrupted batch is still in pending).
        }

        if (schemaReady)
        {
            await DrainAsync(pending).ConfigureAwait(false);
        }
    }

    /// <summary>Bounded shutdown drain: no new batch starts after <see cref="DrainTimeout"/>.</summary>
    public async Task DrainAsync(List<TumLogEntry> pending)
    {
        using var deadline = new CancellationTokenSource(DrainTimeout);
        try
        {
            await FlushOnceAsync(pending, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        int left = pending.Count + _ready.Sum(b => b.Count) + _buffer.Reader.Count;
        if (left > 0)
        {
            _logger.LogWarning("OT telemetry: {Count} queued samples were not written before shutdown", left);
        }
    }

    private async Task<bool> TryCreateSchemaAsync(CancellationToken cancellationToken)
    {
        if (!_clickHouse.AutoCreateSchema)
        {
            return true;   // provisioned by the operator (SchemaSql is the required shape): no DDL, start flushing
        }

        try
        {
            await _clickHouse.ExecuteAsync(SchemaSql(_clickHouse.Database, TableName, _retentionDays), cancellationToken).ConfigureAwait(false);
            // Align existing tables' TTL with configured retention (including reductions; when AutoCreateSchema is false,
            // operators remain responsible for provisioning the matching TTL).
            await _clickHouse.ExecuteAsync(
                $"ALTER TABLE {_clickHouse.Database}.{TableName} MODIFY TTL toDateTime(timestamp) + INTERVAL {_retentionDays} DAY",
                cancellationToken).ConfigureAwait(false);

            IReadOnlyList<string> tenantTables = await _clickHouse.ListTablesAsync(_clickHouse.Database, $"{TableName}_t_", cancellationToken).ConfigureAwait(false);
            foreach (string tenantTable in tenantTables)
            {
                await _clickHouse.ExecuteAsync(
                    $"ALTER TABLE {_clickHouse.Database}.{tenantTable} MODIFY TTL toDateTime(timestamp) + INTERVAL {_retentionDays} DAY",
                    cancellationToken).ConfigureAwait(false);
                _tenantTablesReady.Add(tenantTable);
            }
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Could not create or align TTL on {Table}; samples stay buffered and the DDL is retried", TableName);
            return false;
        }

        try
        {
            // Tables created before the deduplication window existed get it; failing here only weakens retry dedup.
            await _clickHouse.ExecuteAsync(
                $"ALTER TABLE {_clickHouse.Database}.{TableName} MODIFY SETTING non_replicated_deduplication_window = 1000", cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Could not set the deduplication window on {Table}; continuing", TableName);
        }

        return true;
    }

    /// <summary>
    /// Writes <paramref name="pending"/> (a batch that failed before) unchanged first, then fills new batches from the
    /// buffer. Each batch is sent with a token derived from its rows, so a retry of a batch ClickHouse already committed
    /// is deduplicated. A failed batch stays in <paramref name="pending"/>; cancellation stops before the next batch.
    /// </summary>
    public async Task FlushOnceAsync(List<TumLogEntry> pending, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            if (pending.Count == 0)
            {
                int next = NextWritable();
                if (next < 0)
                {
                    // Take up to BatchSize samples and split them by tenant, keeping each tenant's order: interleaved
                    // tenants give one batch per tenant per window, not one insert per sample.
                    var window = new List<TumLogEntry>(BatchSize);
                    while (window.Count < BatchSize && _buffer.Reader.TryRead(out var sample))
                    {
                        window.Add(sample);
                    }

                    foreach (var group in window.GroupBy(TenantOf, StringComparer.Ordinal))
                    {
                        _ready.Add(group.ToList());
                    }

                    next = NextWritable();
                }

                if (next < 0)
                {
                    return;   // nothing queued, or only batches whose tenant table is waiting for its retry time
                }

                pending.AddRange(_ready[next]);
                _ready.RemoveAt(next);
            }

            string table = TableFor(TenantOf(pending[0]));
            try
            {
                await EnsureTenantTableAsync(table, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                // One tenant's table failing must not hold up the others: its batch waits behind them and the table is
                // tried again after TenantTableRetryDelay (a transient failure recovers, a permanent one stays bounded).
                _tableRetryAt[table] = DateTimeOffset.UtcNow + TenantTableRetryDelay;
                _ready.Add(new List<TumLogEntry>(pending));
                pending.Clear();
                TrimWaiting(table);
                _logger.LogWarning(ex, "Could not create OT table {Table}; its samples wait and the table is retried", table);
                continue;
            }

            string rows = FormatRows(pending);
            string token = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(rows)));
            try
            {
                await _clickHouse.InsertJsonEachRowAsync(table, rows, deduplicationToken: token, cancellationToken: cancellationToken).ConfigureAwait(false);
                pending.Clear();
            }
            catch (ClickHouseRequestException ex) when (ex.IsPermanent)
            {
                // The same rows would fail forever and block everything behind them: drop and count this batch only.
                Interlocked.Add(ref _dropped, pending.Count);
                _logger.LogError(ex, "ClickHouse rejected an OT telemetry batch (code {Code}); {Count} samples dropped", ex.ErrorCode, pending.Count);
                pending.Clear();
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "OT telemetry insert failed; {Count} samples kept for the next attempt", pending.Count);
                return;
            }
        }
    }

    private string TenantOf(TumLogEntry sample) => _tenantOf.TryGetValue(sample, out var t) ? t : TenantIds.Default;

    /// <summary>The first queued batch whose table is not waiting for a retry, or -1.</summary>
    private int NextWritable()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        for (int i = 0; i < _ready.Count; i++)
        {
            if (!_tableRetryAt.TryGetValue(TableFor(TenantOf(_ready[i][0])), out var at) || at <= now)
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>Keeps a failing tenant table's waiting samples bounded: the oldest batches beyond the limit are dropped.</summary>
    private void TrimWaiting(string table)
    {
        var batches = _ready.Where(b => TableFor(TenantOf(b[0])) == table).ToList();
        int waiting = batches.Sum(b => b.Count);
        foreach (var oldest in batches)
        {
            if (waiting <= MaxWaitingPerTenantTable)
            {
                break;
            }

            _ready.Remove(oldest);
            waiting -= oldest.Count;
            Interlocked.Add(ref _dropped, oldest.Count);
            _logger.LogError("OT table {Table} still cannot be created; {Count} of its oldest samples dropped", table, oldest.Count);
        }
    }

    /// <summary>The default tenant writes <see cref="TableName"/>; another tenant "{TableName}_t_{id}" ('-' as '_').</summary>
    public static string TableFor(string tenantId)
        => tenantId == TenantIds.Default ? TableName : Tum.Siem.Infrastructure.Tenancy.TenantClickHouse.TableName(TableName, tenantId);

    /// <summary>A tenant table is created on its first batch (the default table is created at start-up).</summary>
    private async Task EnsureTenantTableAsync(string table, CancellationToken cancellationToken)
    {
        if (table == TableName || !_clickHouse.AutoCreateSchema || _tenantTablesReady.Contains(table))
        {
            return;
        }

        await _clickHouse.ExecuteAsync(SchemaSql(_clickHouse.Database, table, _retentionDays), cancellationToken).ConfigureAwait(false);
        await _clickHouse.ExecuteAsync(
            $"ALTER TABLE {_clickHouse.Database}.{table} MODIFY TTL toDateTime(timestamp) + INTERVAL {_retentionDays} DAY",
            cancellationToken).ConfigureAwait(false);
        _tenantTablesReady.Add(table);
    }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Interfaces;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Audit;

/// <summary>
/// Durable, SHA-256 hash-chained web activity audit trail inspired by Audit.NET.
/// Persists every console/API action in append-only JSONL storage and mirrors critical
/// security mutations and authorization denials into the WORM Merkle ledger.
/// </summary>
public sealed class WebAuditService : IWebAuditService
{
    /// <summary>
    /// True for the WORM archive API itself (<c>/api/worm</c> or anything below it), on a path-segment boundary so an
    /// unrelated route such as <c>/api/wormhole</c> is neither mirrored nor classified as compliance audit.
    /// </summary>
    public static bool IsWormRoute(string? path)
    {
        const string prefix = "/api/worm";
        return path is not null &&
               path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
               (path.Length == prefix.Length || path[prefix.Length] is '/' or '?');
    }

    private const string AuditLogFileName = "web_audit_logs.jsonl";
    private const int DefaultMaxInMemoryRecords = 20_000;
    private static readonly string GenesisHash = new('0', 64);

    private static readonly JsonSerializerOptions JsonLineOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private static readonly JsonSerializerOptions ExportJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    /// <summary>Size of the in-memory query window; a test seam so eviction can be exercised with a few records.</summary>
    internal int MaxInMemoryRecords { get; init; } = DefaultMaxInMemoryRecords;

    private readonly TimeSpan _mirrorWaitLimit;
    private readonly string _auditFilePath;
    private readonly ITamperProofLogStorage? _wormStorage;
    private readonly ITumPiiSanitizer? _piiSanitizer;
    private readonly ILogger<WebAuditService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly object _lock = new();
    private readonly List<WebAuditEventRecord> _records = new();
    private string _lastHashSha256 = GenesisHash;
    private bool _hashChainValid = true;
    private readonly List<(WebAuditEventRecord Record, byte[] Line, TaskCompletionSource<WebAuditEventRecord> Durable)> _pendingLines = new();
    private bool _flushing;
    private bool _appendsHalted;
    private long _haltedAtLength;
    private bool _chainValidBeforeHalt;
    private string _lastDurableHashSha256 = GenesisHash;   // head of the chain as written to disk

    public WebAuditService(
        IOptions<SiemServerOptions> options,
        ILogger<WebAuditService> logger,
        ITamperProofLogStorage? wormStorage = null,
        ITumPiiSanitizer? piiSanitizer = null,
        TimeProvider? timeProvider = null,
        TimeSpan? wormMirrorWaitLimit = null)
    {
        _mirrorWaitLimit = wormMirrorWaitLimit is { } limit && limit > TimeSpan.Zero ? limit : TimeSpan.FromSeconds(5);
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);

        Directory.CreateDirectory(storageDir);
        _auditFilePath = Path.Combine(storageDir, AuditLogFileName);
        _wormStorage = wormStorage;
        _piiSanitizer = piiSanitizer;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;

        LoadExistingLedger();
        _lastDurableHashSha256 = _lastHashSha256;
    }

    public async Task<WebAuditEventRecord> RecordAsync(
        WebAuditEventRecord entry,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        string safeSummary = SanitizeText(AuditTextSanitizer.StripControlChars(entry.ActionSummary) ?? string.Empty);
        string? safeQuery = entry.QueryStringMasked != null ? SanitizeText(AuditTextSanitizer.StripControlChars(entry.QueryStringMasked) ?? string.Empty) : null;
        string safeUser = string.IsNullOrWhiteSpace(entry.Username) ? "anonymous" : (AuditTextSanitizer.StripControlChars(entry.Username) ?? "anonymous").Trim();
        string safeIp = string.IsNullOrWhiteSpace(entry.ClientIp) ? "unknown" : (AuditTextSanitizer.StripControlChars(entry.ClientIp) ?? "unknown").Trim();
        string? safeUa = entry.UserAgent != null ? AuditTextSanitizer.StripControlChars(entry.UserAgent) : null;
        string? safeTarget = entry.TargetResource != null ? AuditTextSanitizer.StripControlChars(entry.TargetResource) : null;
        string? safeDesc = entry.ActionDescription != null ? SanitizeText(AuditTextSanitizer.StripControlChars(entry.ActionDescription) ?? string.Empty) : null;
        bool shouldMirrorToWorm = ShouldMirrorToWorm(entry);

        WebAuditEventRecord chained;
        TaskCompletionSource<WebAuditEventRecord> durable = new(TaskCreationOptions.RunContinuationsAsynchronously);
        bool writer;
        lock (_lock)
        {
            // Halted after a failed write that could not be undone: try the restore again; resume only once it succeeds.
            if (_appendsHalted)
            {
                if (!TryTruncate(_haltedAtLength))
                {
                    throw new IOException("Web audit appends are halted: an earlier write failed and the file could not be restored.");
                }

                _appendsHalted = false;
                _hashChainValid = _chainValidBeforeHalt;   // the file ends at the chain head again; keep any earlier verdict
                _logger.LogWarning("Web audit file '{Path}' restored to {Length} bytes; appends resumed.", _auditFilePath, _haltedAtLength);
            }

            string prevHash = _lastHashSha256;
            WebAuditEventRecord unsigned = entry with
            {
                EventId = string.IsNullOrWhiteSpace(entry.EventId) ? Guid.NewGuid().ToString("N") : entry.EventId,
                TimestampUtc = entry.TimestampUtc == default ? _timeProvider.GetUtcNow() : entry.TimestampUtc,
                Username = safeUser,
                ActionSummary = safeSummary,
                ActionDescription = safeDesc,
                TargetResource = safeTarget,
                UserAgent = safeUa,
                QueryStringMasked = safeQuery,
                ClientIp = safeIp,
                WormMirrored = shouldMirrorToWorm && _wormStorage != null,
                WormMirror = null,   // delivery status is service-owned and memory-only: never taken from the caller
                HashVersion = 2,
                PreviousHashSha256 = prevHash,
                IntegrityHashSha256 = string.Empty
            };

            string integrityHash = ComputeRecordHash(unsigned);
            chained = unsigned with { IntegrityHashSha256 = integrityHash };

            // Chained now (in order) but visible to queries and exports only once it is on disk.
            _pendingLines.Add((chained, SerializeLine(chained), durable));
            writer = !_flushing;
            _flushing = true;
            _lastHashSha256 = integrityHash;
        }

        if (writer)
        {
            // In the background, so this caller waits for its own line only, not for everyone queued behind it.
            _ = Task.Run(WritePendingLines, CancellationToken.None);
        }

        // On disk before the request completes, as before. The written record can differ from `chained` only in its
        // hashes: it is re-chained if an earlier batch failed while it was queued.
        chained = await durable.Task.ConfigureAwait(false);

        if (shouldMirrorToWorm && _wormStorage != null)
        {
            DateTimeOffset attemptedAt = _timeProvider.GetUtcNow();
            // The status returned with the record. It is carried here, not read back from the bounded cache, because a
            // large batch can evict the record before its mirror completes.
            WormMirrorDeliveryStatus returnedStatus = new()
            {
                State = WormMirrorStates.Pending,
                AttemptCount = 1,
                LastAttemptUtc = attemptedAt
            };
            SetMirrorStatus(chained.IntegrityHashSha256, returnedStatus);

            try
            {
                string severity = chained.StatusCode is 401 or 403 ? "Warning" : "Information";

                var wormEntry = new TumLogEntry
                {
                    ApplicationName = "tum-siem-web-audit",
                    Environment = "Production",
                    EventName = $"WEB.AUDIT.{chained.EventType}",
                    Severity = severity,
                    Category = chained.StatusCode is 401 or 403 ? LogCategory.SecurityThreat : LogCategory.AuditTrail,
                    TimestampUtc = chained.TimestampUtc,
                    ClientIp = chained.ClientIp,
                    UserId = chained.Username,
                    StandardAction = $"{chained.HttpMethod} {chained.RequestPath}",
                    PayloadSanitized =
                        $"actor={chained.Username} role={chained.UserRole ?? "none"} " +
                        $"action={chained.HttpMethod} {chained.RequestPath} status={chained.StatusCode} " +
                        $"outcome={chained.Outcome} durationMs={chained.DurationMs:F1} traceId={chained.TraceId} " +
                        $"auditHash={chained.IntegrityHashSha256[..16]}"
                };

                // Invariant: the caller never waits on the mirror longer than its own deadline, started only now (the
                // caller's may have run out while the JSONL write was syncing). The token only stops an append that is
                // still queued; once the ledger has selected it, a stalled write or flush cannot be cancelled, so the
                // wait itself is bounded. An expired wait leaves the mirror unconfirmed (it may still commit) and its
                // eventual outcome is observed, never abandoned as an unobserved fault.
                var mirrorDeadline = new CancellationTokenSource(_mirrorWaitLimit);
                string mirroredEventId = chained.EventId;
                string mirroredHash = chained.IntegrityHashSha256;
                // The task awaited below is the one that publishes the terminal status, so a completed task always means
                // a published status (no separate callback to race with). It never faults: every outcome is recorded.
                Task<WormMirrorDeliveryStatus> mirror = Task.Run(async () =>
                {
                    WormMirrorDeliveryStatus outcome;
                    try
                    {
                        await _wormStorage.AppendEntryAsync(wormEntry, mirrorDeadline.Token).ConfigureAwait(false);
                        outcome = new WormMirrorDeliveryStatus { State = WormMirrorStates.Confirmed, AttemptCount = 1, LastAttemptUtc = attemptedAt };
                    }
                    catch (Exception ex)
                    {
                        outcome = MirrorFaultOutcome(mirroredEventId, attemptedAt, ex);
                    }
                    finally
                    {
                        mirrorDeadline.Dispose();
                    }

                    // The eventual outcome always wins, including over an Unconfirmed set when the wait expired.
                    SetMirrorStatus(mirroredHash, outcome);
                    return outcome;
                }, CancellationToken.None);
                // Explicitly not the caller's token: the record is already durable and mirrored, a client that disconnects
                // must not abandon the mirror's outcome; the time limit alone bounds this wait.
                returnedStatus = await mirror.WaitAsync(_mirrorWaitLimit + TimeSpan.FromMilliseconds(250), CancellationToken.None).ConfigureAwait(false);
            }
            catch (TimeoutException ex)
            {
                _logger.LogWarning(ex, "WORM mirror of web audit event '{EventId}' was not confirmed in time; it may still be recorded.", chained.EventId);
                returnedStatus = new WormMirrorDeliveryStatus
                {
                    State = WormMirrorStates.Unconfirmed,
                    AttemptCount = 1,
                    LastAttemptUtc = attemptedAt
                };
                SetMirrorStatus(chained.IntegrityHashSha256, returnedStatus, onlyIfPending: true);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed mirroring critical web audit event '{EventId}' into WORM ledger.", chained.EventId);
                // Failed before any append was handed to the ledger: nothing was written.
                returnedStatus = new WormMirrorDeliveryStatus
                {
                    State = WormMirrorStates.Failed,
                    AttemptCount = 1,
                    LastAttemptUtc = attemptedAt,
                    LastError = MirrorFailedReason
                };
                SetMirrorStatus(chained.IntegrityHashSha256, returnedStatus);
            }

            chained = chained with { WormMirror = returnedStatus };
        }

        return chained;
    }

    private const string MirrorFailedReason = "mirror_append_failed";
    private const string MirrorCancelledReason = "mirror_append_cancelled";

    /// <summary>
    /// The terminal delivery status of a faulted mirror append. A cancellation proves the append never started
    /// (the token only stops a queued append), so only that is <see cref="WormMirrorStates.Failed"/>. Any other fault
    /// is indeterminate: the ledger can keep the entry bytes when its flush and rollback both fail, so it is reported as
    /// <see cref="WormMirrorStates.Unconfirmed"/> and never as proof of absence. The reason is a fixed code for readers
    /// (exception text can carry internal paths), the detail goes to the service log only.
    /// </summary>
    private WormMirrorDeliveryStatus MirrorFaultOutcome(string eventId, DateTimeOffset attemptedAt, Exception ex)
    {
        _logger.LogWarning(ex, "WORM mirror append of web audit event '{EventId}' failed.", eventId);

        bool cancelled = ex is OperationCanceledException;
        return new WormMirrorDeliveryStatus
        {
            State = cancelled ? WormMirrorStates.Failed : WormMirrorStates.Unconfirmed,
            AttemptCount = 1,
            LastAttemptUtc = attemptedAt,
            LastError = cancelled ? MirrorCancelledReason : MirrorFailedReason
        };
    }

    /// <summary>
    /// Records a mirror delivery status on the in-memory copy of the record (newest first: the record was just
    /// written). The persisted line and the integrity hash are untouched. A record that already left the in-memory
    /// window has nothing to update. The record is matched by its integrity hash, unique per chained record, never by
    /// <c>EventId</c>, which a caller can repeat: a status must not land on another record that shares the id.
    /// </summary>
    private void SetMirrorStatus(string integrityHash, WormMirrorDeliveryStatus status, bool onlyIfPending = false)
    {
        lock (_lock)
        {
            for (int i = _records.Count - 1; i >= 0; i--)
            {
                if (!string.Equals(_records[i].IntegrityHashSha256, integrityHash, StringComparison.Ordinal))
                {
                    continue;
                }

                if (onlyIfPending && _records[i].WormMirror?.State != WormMirrorStates.Pending)
                {
                    return;
                }

                _records[i] = _records[i] with { WormMirror = status };
                return;
            }
        }
    }

    /// <summary>
    /// The record as query and export report it: a record without a tracked status is <c>NotApplicable</c> when no
    /// mirror was requested and <c>Unknown</c> when one was (this process has no delivery history for it).
    /// </summary>
    private static WebAuditEventRecord WithReportedMirrorStatus(WebAuditEventRecord record)
        => record.WormMirror != null
            ? record
            : record with
            {
                WormMirror = new WormMirrorDeliveryStatus
                {
                    State = record.WormMirrored ? WormMirrorStates.Unknown : WormMirrorStates.NotApplicable
                }
            };

    public WebAuditQueryResponse Query(WebAuditQueryFilter filter)
    {
        ArgumentNullException.ThrowIfNull(filter);

        int limit = Math.Clamp(filter.Limit, 1, 500);
        int offset = Math.Max(0, filter.Offset);

        List<WebAuditEventRecord> snapshot;
        bool chainValid;
        lock (_lock)
        {
            snapshot = _records.ToList();
            chainValid = _hashChainValid;
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        DateTimeOffset cutoff24h = now.AddHours(-24);

        var summary = new WebAuditSummaryStats
        {
            TotalEvents = snapshot.Count,
            Last24HoursCount = snapshot.Count(r => r.TimestampUtc >= cutoff24h),
            DeniedCount = snapshot.Count(r => r.Outcome == WebAuditOutcomes.Denied || r.StatusCode is 401 or 403),
            ErrorCount = snapshot.Count(r => r.StatusCode >= 500),
            UniqueUsersCount = snapshot.Select(r => r.Username).Where(u => !string.IsNullOrWhiteSpace(u)).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            UniqueIpsCount = snapshot.Select(r => r.ClientIp).Where(ip => !string.IsNullOrWhiteSpace(ip) && ip != "unknown").Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            WormMirroredCount = snapshot.Count(r => r.WormMirrored),
            WormMirrorConfirmedCount = snapshot.Count(r => r.WormMirror?.State == WormMirrorStates.Confirmed),
            WormMirrorUndeliveredCount = snapshot.Count(r => r.WormMirror?.State is WormMirrorStates.Pending or WormMirrorStates.Unconfirmed or WormMirrorStates.Failed),
            HighSeverityCount = snapshot.Count(r => string.Equals(r.EventSeverity, "High", StringComparison.OrdinalIgnoreCase) || string.Equals(r.EventSeverity, "Critical", StringComparison.OrdinalIgnoreCase)),
            PollingFilteredCount = snapshot.Count(r => r.IsNoisePolling),
            HashChainValid = chainValid,
            TopUsers = snapshot
                .GroupBy(r => r.Username, StringComparer.OrdinalIgnoreCase)
                .Select(g => new WebAuditBucketCount { Key = g.Key, Count = g.Count() })
                .OrderByDescending(x => x.Count)
                .ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
                .Take(6)
                .ToList(),
            TopCategories = snapshot
                .GroupBy(r => r.ActionCategory, StringComparer.OrdinalIgnoreCase)
                .Select(g => new WebAuditBucketCount { Key = g.Key, Count = g.Count() })
                .OrderByDescending(x => x.Count)
                .ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
                .Take(6)
                .ToList()
        };

        IEnumerable<WebAuditEventRecord> filtered = ApplyFilter(snapshot, filter);
        var ordered = filtered
            .OrderByDescending(r => r.TimestampUtc)
            .ToList();

        return new WebAuditQueryResponse
        {
            TotalMatched = ordered.Count,
            Limit = limit,
            Offset = offset,
            Summary = summary,
            Events = ordered.Skip(offset).Take(limit).Select(WithReportedMirrorStatus).ToList()
        };
    }

    public byte[] Export(WebAuditQueryFilter filter, string format)
    {
        ArgumentNullException.ThrowIfNull(filter);

        List<WebAuditEventRecord> snapshot;
        lock (_lock)
        {
            snapshot = _records.ToList();
        }

        int cap = Math.Clamp(filter.Limit <= 0 ? 5000 : filter.Limit, 1, 10_000);
        var rows = ApplyFilter(snapshot, filter)
            .OrderByDescending(r => r.TimestampUtc)
            .Take(cap)
            .Select(WithReportedMirrorStatus)
            .ToList();

        if (string.Equals(format?.Trim(), "json", StringComparison.OrdinalIgnoreCase))
        {
            return Encoding.UTF8.GetBytes(AotJson.Serialize(rows, ExportJsonOptions));
        }

        var sb = new StringBuilder();
        sb.AppendLine("timestampUtc,eventId,eventType,eventSeverity,username,userRole,authScheme,sessionId,httpMethod,requestPath,targetResource,actionDescription,actionCategory,statusCode,outcome,durationMs,clientIp,isNoisePolling,wormMirrored,integrityHashSha256,wormMirrorState");
        foreach (var r in rows)
        {
            sb.Append(CsvCell(r.TimestampUtc.ToString("O", CultureInfo.InvariantCulture))).Append(',');
            sb.Append(CsvCell(r.EventId)).Append(',');
            sb.Append(CsvCell(r.EventType)).Append(',');
            sb.Append(CsvCell(r.EventSeverity)).Append(',');
            sb.Append(CsvCell(r.Username)).Append(',');
            sb.Append(CsvCell(r.UserRole ?? string.Empty)).Append(',');
            sb.Append(CsvCell(r.AuthScheme)).Append(',');
            sb.Append(CsvCell(r.SessionId ?? string.Empty)).Append(',');
            sb.Append(CsvCell(r.HttpMethod)).Append(',');
            sb.Append(CsvCell(r.RequestPath)).Append(',');
            sb.Append(CsvCell(r.TargetResource ?? string.Empty)).Append(',');
            sb.Append(CsvCell(r.ActionDescription ?? r.ActionSummary)).Append(',');
            sb.Append(CsvCell(r.ActionCategory)).Append(',');
            sb.Append(r.StatusCode.ToString(CultureInfo.InvariantCulture)).Append(',');
            sb.Append(CsvCell(r.Outcome)).Append(',');
            sb.Append(r.DurationMs.ToString("F2", CultureInfo.InvariantCulture)).Append(',');
            sb.Append(CsvCell(r.ClientIp)).Append(',');
            sb.Append(r.IsNoisePolling ? "true" : "false").Append(',');
            sb.Append(r.WormMirrored ? "true" : "false").Append(',');
            sb.Append(CsvCell(r.IntegrityHashSha256)).Append(',');
            sb.AppendLine(CsvCell(r.WormMirror?.State ?? string.Empty));
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static IEnumerable<WebAuditEventRecord> ApplyFilter(
        IEnumerable<WebAuditEventRecord> source,
        WebAuditQueryFilter filter)
    {
        if (!filter.IncludePolling)
        {
            source = source.Where(r => !r.IsNoisePolling);
        }

        if (!string.IsNullOrWhiteSpace(filter.EventSeverity))
        {
            string sev = filter.EventSeverity.Trim();
            source = source.Where(r => string.Equals(r.EventSeverity, sev, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(filter.Username))
        {
            string u = filter.Username.Trim();
            source = source.Where(r => r.Username.Contains(u, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(filter.Method))
        {
            string m = filter.Method.Trim();
            source = source.Where(r => string.Equals(r.HttpMethod, m, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(filter.PathContains))
        {
            string p = filter.PathContains.Trim();
            source = source.Where(r =>
                r.RequestPath.Contains(p, StringComparison.OrdinalIgnoreCase) ||
                r.ActionSummary.Contains(p, StringComparison.OrdinalIgnoreCase) ||
                (r.ActionDescription != null && r.ActionDescription.Contains(p, StringComparison.OrdinalIgnoreCase)) ||
                (r.TargetResource != null && r.TargetResource.Contains(p, StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(filter.ActionCategory))
        {
            string cat = filter.ActionCategory.Trim();
            source = source.Where(r => string.Equals(r.ActionCategory, cat, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(filter.Outcome))
        {
            string outcome = filter.Outcome.Trim();
            source = source.Where(r => string.Equals(r.Outcome, outcome, StringComparison.OrdinalIgnoreCase));
        }

        if (filter.MinStatus.HasValue)
        {
            source = source.Where(r => r.StatusCode >= filter.MinStatus.Value);
        }

        if (filter.MaxStatus.HasValue)
        {
            source = source.Where(r => r.StatusCode <= filter.MaxStatus.Value);
        }

        if (filter.FromUtc.HasValue)
        {
            source = source.Where(r => r.TimestampUtc >= filter.FromUtc.Value);
        }

        if (filter.ToUtc.HasValue)
        {
            source = source.Where(r => r.TimestampUtc <= filter.ToUtc.Value);
        }

        return source;
    }

    private void LoadExistingLedger()
    {
        if (!File.Exists(_auditFilePath))
        {
            return;
        }

        try
        {
            string expectedPrev = GenesisHash;
            foreach (string line in File.ReadLines(_auditFilePath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var rec = AotJson.Deserialize<WebAuditEventRecord>(line, JsonLineOptions);
                if (rec == null)
                {
                    continue;
                }

                // A delivery status is never trusted from disk: this process has no delivery history for the record.
                if (rec.WormMirror != null)
                {
                    rec = rec with { WormMirror = null };
                }

                string expectedHash = ComputeRecordHash(rec with { IntegrityHashSha256 = string.Empty });
                if (!string.Equals(rec.PreviousHashSha256, expectedPrev, StringComparison.Ordinal) ||
                    !string.Equals(rec.IntegrityHashSha256, expectedHash, StringComparison.Ordinal))
                {
                    _hashChainValid = false;
                }

                expectedPrev = rec.IntegrityHashSha256;
                _lastHashSha256 = rec.IntegrityHashSha256;
                _records.Add(rec);
            }

            if (_records.Count > MaxInMemoryRecords)
            {
                _records.RemoveRange(0, _records.Count - MaxInMemoryRecords);
            }
        }
        catch (Exception ex)
        {
            _hashChainValid = false;
            _logger.LogWarning(ex, "Failed loading existing web audit JSONL ledger from '{Path}'.", _auditFilePath);
        }
    }

    private static byte[] SerializeLine(WebAuditEventRecord record)
        => Encoding.UTF8.GetBytes(AotJson.Serialize(record.WormMirror == null ? record : record with { WormMirror = null }, JsonLineOptions) + "\n");

    /// <summary>
    /// Group commit (TS-124): every API request is audited, and one fsync per request under the lock capped the whole API
    /// at the disk's fsync rate. A single background writer drains every line queued so far, in chain order, with one
    /// fsync; each caller still waits for its own line to be on disk. Records become visible to queries and exports only
    /// after that.
    /// <para>
    /// If a write fails, the file is cut back to its length before that batch, so its tail is again the last record on
    /// disk (a torn line cannot stay behind). The failed batch's callers fail, as a failed append always did; records
    /// queued behind it were never attempted, so they are re-chained from the last record on disk and written next. If the
    /// file cannot be restored, appends stop and the chain is reported invalid rather than appending after unknown bytes.
    /// </para>
    /// </summary>
    private void WritePendingLines()
    {
        while (true)
        {
            List<(WebAuditEventRecord Record, byte[] Line, TaskCompletionSource<WebAuditEventRecord> Durable)> batch;
            lock (_lock)
            {
                if (_pendingLines.Count == 0)
                {
                    _flushing = false;
                    return;
                }

                batch = new List<(WebAuditEventRecord Record, byte[] Line, TaskCompletionSource<WebAuditEventRecord> Durable)>(_pendingLines);
                _pendingLines.Clear();
            }

            long lengthBefore = -1;
            Exception? failure = null;
            for (int attempt = 1; attempt <= 2; attempt++)   // one retry: a transient error should not fail a whole batch
            {
                failure = null;
                lengthBefore = -1;
                try
                {
                    using (var fs = new FileStream(_auditFilePath, FileMode.Append, FileAccess.Write, FileShare.Read))
                    {
                        lengthBefore = fs.Length;
                        foreach (var (_, line, _) in batch)
                        {
                            fs.Write(line, 0, line.Length);
                        }

                        fs.Flush(flushToDisk: true);
                    }

                    break;
                }
                catch (Exception writeError)
                {
                    failure = writeError;
                    if (lengthBefore >= 0 && !TryTruncate(lengthBefore))
                    {
                        break;   // cannot undo it: no retry on top of unknown bytes
                    }
                }
            }

            if (failure is { } ex)
            {
                bool restored = lengthBefore < 0 || TryTruncate(lengthBefore);
                lock (_lock)
                {
                    if (restored)
                    {
                        string head = _lastDurableHashSha256;
                        for (int i = 0; i < _pendingLines.Count; i++)
                        {
                            var (record, _, done) = _pendingLines[i];
                            var relinked = record with { PreviousHashSha256 = head, IntegrityHashSha256 = string.Empty };
                            relinked = relinked with { IntegrityHashSha256 = ComputeRecordHash(relinked) };
                            _pendingLines[i] = (relinked, SerializeLine(relinked), done);
                            head = relinked.IntegrityHashSha256;
                        }

                        _lastHashSha256 = head;
                    }
                    else
                    {
                        _appendsHalted = true;
                        _haltedAtLength = lengthBefore;
                        _chainValidBeforeHalt = _hashChainValid;
                        _hashChainValid = false;
                        _lastHashSha256 = _lastDurableHashSha256;   // the failed batch and everything queued behind it are gone
                        batch.AddRange(_pendingLines);
                        _pendingLines.Clear();
                    }
                }

                if (restored)
                {
                    _logger.LogError(ex,
                        "Failed writing {Count} web audit records to '{Path}'; the file was restored and later records re-chained.",
                        batch.Count, _auditFilePath);
                }
                else
                {
                    _logger.LogError(ex,
                        "Failed writing {Count} web audit records to '{Path}' and could not restore it; audit appends are halted.",
                        batch.Count, _auditFilePath);
                }
                foreach (var (_, _, done) in batch)
                {
                    done.SetException(ex);
                }

                continue;
            }

            lock (_lock)
            {
                _lastDurableHashSha256 = batch[^1].Record.IntegrityHashSha256;
                _records.AddRange(batch.Select(b => b.Record));
                if (_records.Count > MaxInMemoryRecords)
                {
                    _records.RemoveRange(0, _records.Count - MaxInMemoryRecords);
                }
            }

            foreach (var (record, _, done) in batch)
            {
                done.SetResult(record);
            }
        }
    }

    /// <summary>Cuts the audit file back to <paramref name="length"/> bytes; false if that fails.</summary>
    private bool TryTruncate(long length)
    {
        try
        {
            using var fs = new FileStream(_auditFilePath, FileMode.Open, FileAccess.Write, FileShare.Read);
            fs.SetLength(length);
            fs.Flush(flushToDisk: true);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Could not restore web audit file '{Path}' to {Length} bytes.", _auditFilePath, length);
            return false;
        }
    }

    private string SanitizeText(string input)
    {
        if (string.IsNullOrEmpty(input) || _piiSanitizer == null)
        {
            return input ?? string.Empty;
        }

        try
        {
            return _piiSanitizer.SanitizeText(input).SanitizedText;
        }
        catch
        {
            return input;
        }
    }

    private static bool ShouldMirrorToWorm(WebAuditEventRecord entry)
    {
        if (entry.StatusCode is 401 or 403)
        {
            return true;
        }

        if (entry.RequestPath.StartsWith("/api/auth/", StringComparison.OrdinalIgnoreCase) ||
            entry.RequestPath.StartsWith("/oauth2/", StringComparison.OrdinalIgnoreCase))
        {
            return !string.Equals(entry.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase) ||
                   entry.RequestPath.Contains("/callback", StringComparison.OrdinalIgnoreCase);
        }

        if (entry.RequestPath.StartsWith("/api/audit/web/export", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        bool isMutation = entry.HttpMethod is "POST" or "PUT" or "PATCH" or "DELETE";
        if (!isMutation)
        {
            return false;
        }

        return entry.RequestPath.StartsWith("/api/users", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/settings", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/sigma", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/agents", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/agent-groups", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/compliance", StringComparison.OrdinalIgnoreCase) ||
               IsWormRoute(entry.RequestPath) ||
               entry.RequestPath.StartsWith("/api/incidents", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/alerts", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/ai/config", StringComparison.OrdinalIgnoreCase) ||
               // AI calls send (redacted) telemetry to, or probe, an external endpoint: WORM evidence too.
               entry.RequestPath.StartsWith("/api/ai/analyze", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/ai/test", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/deployment", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/infra", StringComparison.OrdinalIgnoreCase) ||
               entry.RequestPath.StartsWith("/api/integrations", StringComparison.OrdinalIgnoreCase);
    }

    private static string ComputeRecordHash(WebAuditEventRecord record)
    {
        string canonical = record.HashVersion >= 2
            ? CanonicalizeV2(record)
            : string.Join("|",
                record.EventId,
                record.TimestampUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                record.EventType,
                record.Username,
                record.UserRole ?? string.Empty,
                record.HttpMethod,
                record.RequestPath,
                record.QueryStringMasked ?? string.Empty,
                record.StatusCode.ToString(CultureInfo.InvariantCulture),
                record.ClientIp,
                record.Outcome,
                record.PreviousHashSha256);

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string CanonicalizeV2(WebAuditEventRecord record)
    {
        var sb = new StringBuilder(512);
        static void AppendField(StringBuilder builder, string? value)
        {
            string normalized = value ?? string.Empty;
            builder.Append(normalized.Length.ToString(CultureInfo.InvariantCulture))
                .Append(':')
                .Append(normalized)
                .Append('|');
        }

        AppendField(sb, "v2");
        AppendField(sb, record.EventId);
        AppendField(sb, record.TimestampUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        AppendField(sb, record.EventType);
        AppendField(sb, record.Username);
        AppendField(sb, record.UserRole);
        AppendField(sb, record.HttpMethod);
        AppendField(sb, record.RequestPath);
        AppendField(sb, record.QueryStringMasked);
        AppendField(sb, record.ActionCategory);
        AppendField(sb, record.ActionSummary);
        AppendField(sb, record.ActionDescription);
        AppendField(sb, record.TargetResource);
        AppendField(sb, record.EventSeverity);
        AppendField(sb, record.SessionId);
        AppendField(sb, record.IsNoisePolling ? "1" : "0");
        AppendField(sb, record.StatusCode.ToString(CultureInfo.InvariantCulture));
        AppendField(sb, record.ClientIp);
        AppendField(sb, record.Outcome);
        AppendField(sb, record.PreviousHashSha256);
        return sb.ToString();
    }

    private static string CsvCell(string value)
    {
        string safe = value ?? string.Empty;
        if (safe.Length > 0 && (safe[0] == '=' || safe[0] == '+' || safe[0] == '-' || safe[0] == '@'))
        {
            safe = "'" + safe;
        }

        return "\"" + safe.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}

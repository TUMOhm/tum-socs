// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// The built-in hunt hypotheses, run over <see cref="ILogQueryStore"/> with paging (ClickHouse history when configured,
/// not the 800-entry recent window), with a persisted audit record per run. Suggested containment is only ever
/// registered as a pending proposal in the human approval gate; a hunt never executes anything.
/// </summary>
public sealed class AutonomousHuntService : IAutonomousHuntService
{
    /// <summary>Rows per query page.</summary>
    public const int PageSize = 1_000;

    /// <summary>Rows one query may read in a run; beyond it the run is marked truncated.</summary>
    public const int MaxRowsPerQuery = 50_000;

    /// <summary>Longest window one run may cover.</summary>
    public static readonly TimeSpan MaxWindow = TimeSpan.FromDays(7);

    /// <summary>H1: a POST body at least this large (BytesReceived or request_length) is oversized.</summary>
    public const long OversizedPostBytes = 1_000_000;

    /// <summary>H1: the outbound connection must follow the upload within this time.</summary>
    public static readonly TimeSpan EgressWithin = TimeSpan.FromMinutes(10);

    /// <summary>H1: a destination allowed at most this many times in the window plus a day before it is rare.</summary>
    public const int RareDestinationMaxSeen = 2;

    /// <summary>H2: AUTH.FAILED counts are bucketed by this.</summary>
    public static readonly TimeSpan BurstBucket = TimeSpan.FromMinutes(5);

    /// <summary>H2: a bucket is a burst at this z-score over the preceding day, with at least <see cref="BurstMinCount"/> failures.</summary>
    public const double BurstZ = 3.0;

    /// <summary>H2: minimum failures in a burst bucket.</summary>
    public const int BurstMinCount = 10;

    private const int MaxRunsKept = 500;
    private static readonly TimeSpan Baseline = TimeSpan.FromDays(1);
    private static readonly TimeSpan ProposalDedupe = TimeSpan.FromDays(1);
    private static readonly string[] AppEndpointSuffixes = [".php", ".jsp", ".jspx", ".do", ".action"];

    private readonly ILogQueryStore _store;
    private readonly IContainmentApprovalService _containment;
    private readonly string _runsFile;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly object _lock = new();
    private readonly List<HuntRunRecord> _runs = new();
    private readonly Dictionary<string, DateTimeOffset> _proposed = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Func<Scan, DateTimeOffset, DateTimeOffset, string, CancellationToken, Task<IReadOnlyList<HuntFinding>>>> _hunts;

    public AutonomousHuntService(ILogQueryStore store, IContainmentApprovalService containment, string runsFilePath, TimeProvider? timeProvider = null, ILogger<AutonomousHuntService>? logger = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _containment = containment ?? throw new ArgumentNullException(nameof(containment));
        _runsFile = runsFilePath ?? throw new ArgumentNullException(nameof(runsFilePath));
        _time = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<AutonomousHuntService>.Instance;
        _hunts = new Dictionary<string, Func<Scan, DateTimeOffset, DateTimeOffset, string, CancellationToken, Task<IReadOnlyList<HuntFinding>>>>(StringComparer.Ordinal)
        {
            [HuntTemplates.WebUploadThenRareEgress] = HuntWebUploadThenRareEgressAsync,
            [HuntTemplates.OutageAuthBurst] = (scan, from, to, _, ct) => HuntOutageAuthBurstAsync(scan, from, to, ct)
        };
        LoadRuns();
    }

    public IReadOnlyList<HuntRunRecord> ListRuns(int limit = 50)
    {
        lock (_lock)
        {
            return _runs.AsEnumerable().Reverse().Take(Math.Clamp(limit, 1, MaxRunsKept)).ToList();
        }
    }

    public async Task<HuntRunRecord> RunAsync(string template, DateTimeOffset fromUtc, DateTimeOffset toUtc, string trigger, string? requestedBy, CancellationToken cancellationToken = default)
    {
        // Dispatch by lookup: the name only selects one of the built-in hunts (the API is behind hunting:run).
        if (template == null || !_hunts.TryGetValue(template, out var hunt))
        {
            throw new ArgumentException($"Unknown hunt template '{template}'. Known: {string.Join(", ", HuntTemplates.All)}.");
        }

        if (toUtc <= fromUtc || toUtc - fromUtc > MaxWindow)
        {
            throw new ArgumentException($"The hunt window must be non-empty and at most {MaxWindow.TotalDays:0} days.");
        }

        var scan = new Scan();
        DateTimeOffset started = _time.GetUtcNow();
        string id = Guid.NewGuid().ToString("N");
        IReadOnlyList<HuntFinding> findings = Array.Empty<HuntFinding>();
        string status = "completed";
        string? error = null;
        try
        {
            findings = await hunt(scan, fromUtc, toUtc, id, cancellationToken).ConfigureAwait(false);
        }
        catch (LogStoreUnavailableException ex)
        {
            status = "failed";
            error = ex.Message;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Any other failure (e.g. registering a proposal) is still audited as a failed run before it propagates.
            Persist(Record(id, template, trigger, requestedBy, started, fromUtc, toUtc, scan, "failed", ex.Message, scan.Findings.ToList()));
            throw;
        }

        var record = Record(id, template, trigger, requestedBy, started, fromUtc, toUtc, scan, status, error, findings);
        Persist(record);
        return record;
    }

    private HuntRunRecord Record(string id, string template, string trigger, string? requestedBy, DateTimeOffset started, DateTimeOffset fromUtc, DateTimeOffset toUtc,
        Scan scan, string status, string? error, IReadOnlyList<HuntFinding> findings) => new()
    {
        Id = id,
        Template = template,
        Trigger = trigger,
        RequestedBy = requestedBy,
        StartedAtUtc = started,
        FinishedAtUtc = _time.GetUtcNow(),
        WindowFromUtc = fromUtc,
        WindowToUtc = toUtc,
        Backend = scan.Backend,
        EventsScanned = scan.Scanned,
        Truncated = scan.Truncated,
        Status = status,
        Error = error,
        Findings = findings
    };

    // ---------------- H1 ----------------

    private async Task<IReadOnlyList<HuntFinding>> HuntWebUploadThenRareEgressAsync(Scan scan, DateTimeOffset from, DateTimeOffset to, string runId, CancellationToken ct)
    {
        var uploads = (await QueryAllAsync(scan, "method:POST", from, to, ct).ConfigureAwait(false))
            .Where(e => HostOf(e) != null && IsAppEndpoint(e.RequestPath) && BodyBytes(e) >= OversizedPostBytes)
            .OrderBy(e => e.TimestampUtc)
            .ToList();
        if (uploads.Count == 0)
        {
            return Array.Empty<HuntFinding>();
        }

        // Every allow to a globally reachable address counts toward rarity, with or without a host name; one spelling
        // per address (::ffff:8.8.8.8 = 8.8.8.8).
        var allows = (await QueryAllAsync(scan, "event:FIREWALL.ALLOW", from - Baseline, to + EgressWithin, ct).ConfigureAwait(false))
            .Select(e => (Entry: e, Dst: PublicDestination(e)))
            .Where(x => x.Dst != null)
            .ToList();
        var seen = allows.GroupBy(x => x.Dst!).ToDictionary(g => g.Key, g => g.Count());

        // Only rare destinations can pair, indexed per host and sorted by time: each upload looks at a short slice
        // instead of scanning every allow.
        var rareByHost = allows
            .Where(x => seen[x.Dst!] <= RareDestinationMaxSeen && HostOf(x.Entry) != null)
            .GroupBy(x => HostOf(x.Entry)!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.OrderBy(x => x.Entry.TimestampUtc).ToList(), StringComparer.OrdinalIgnoreCase);

        var groups = new Dictionary<(string Host, string Dst), PairGroup>();
        foreach (var upload in uploads)
        {
            ct.ThrowIfCancellationRequested();
            string host = HostOf(upload)!;
            if (!rareByHost.TryGetValue(host, out var candidates))
            {
                continue;
            }

            int i = FirstAtOrAfter(candidates, upload.TimestampUtc);
            for (; i < candidates.Count && candidates[i].Entry.TimestampUtc <= upload.TimestampUtc + EgressWithin; i++)
            {
                var key = (host.ToLowerInvariant(), candidates[i].Dst!);
                if (!groups.TryGetValue(key, out var g))
                {
                    groups[key] = g = new PairGroup { First = upload.TimestampUtc, Last = candidates[i].Entry.TimestampUtc, Path = upload.RequestPath ?? string.Empty };
                }

                g.Add(upload.TimestampUtc, candidates[i].Entry.TimestampUtc, upload.LogId, candidates[i].Entry.LogId);
            }
        }

        var findings = scan.Findings;
        foreach (var ((host, dst), g) in groups)
        {
            string summary = $"{host}: oversized POST to {g.Path} followed within {EgressWithin.TotalMinutes:0} min by an allowed outbound connection to rare destination {dst} (seen {seen[dst]}x).";
            findings.Add(new HuntFinding
            {
                Template = HuntTemplates.WebUploadThenRareEgress,
                Summary = summary,
                Entity = dst,
                FirstSeenUtc = g.First,
                LastSeenUtc = g.Last,
                EvidenceLogIds = g.Ids.Take(50).ToList(),
                ProposedContainmentId = await ProposeBlockAsync(dst, summary, runId, ct).ConfigureAwait(false)
            });
        }

        return findings;
    }

    /// <summary>Evidence for one (host, destination) pair, capped at 50 log IDs.</summary>
    private sealed class PairGroup
    {
        public DateTimeOffset First;
        public DateTimeOffset Last;
        public string Path = string.Empty;
        public readonly List<string> Ids = new();

        public void Add(DateTimeOffset uploadAt, DateTimeOffset allowAt, string uploadId, string allowId)
        {
            if (uploadAt < First) First = uploadAt;
            if (allowAt > Last) Last = allowAt;
            foreach (string id in new[] { uploadId, allowId })
            {
                if (Ids.Count < 50 && !Ids.Contains(id)) Ids.Add(id);
            }
        }
    }

    private static int FirstAtOrAfter(List<(TumLogEntry Entry, string? Dst)> sorted, DateTimeOffset at)
    {
        int lo = 0, hi = sorted.Count;
        while (lo < hi)
        {
            int mid = (lo + hi) / 2;
            if (sorted[mid].Entry.TimestampUtc < at) lo = mid + 1; else hi = mid;
        }

        return lo;
    }

    /// <summary>A pending block-indicator proposal for the human gate (once a day per destination); never executed here.</summary>
    private async Task<string?> ProposeBlockAsync(string destination, string reason, string runId, CancellationToken ct)
    {
        DateTimeOffset now = _time.GetUtcNow();
        lock (_lock)
        {
            if (_proposed.TryGetValue(destination, out var at) && now - at < ProposalDedupe)
            {
                return null;
            }

            _proposed[destination] = now;   // reserved while registering: a concurrent run does not duplicate it
        }

        var analysis = new AiThreatAnalysisResponse
        {
            Provider = "autonomous-hunt",
            Model = HuntTemplates.WebUploadThenRareEgress,
            PromptSha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(runId + "|" + destination))).ToLowerInvariant(),
            ContainmentProposals = [new ContainmentProposalDto { Action = ContainmentActionKinds.BlockIndicator, Target = destination, Reason = reason }]
        };
        try
        {
            var registered = await _containment.RegisterAsync(analysis, "autonomous-hunt", ct).ConfigureAwait(false);
            return registered.ContainmentProposals.Count > 0 ? registered.ContainmentProposals[0].Id : null;
        }
        catch
        {
            // Not accepted (registration throws before it accepts): release the reservation so a later run can propose.
            lock (_lock)
            {
                _proposed.Remove(destination);
            }

            throw;
        }
    }

    // ---------------- H2 ----------------

    /// <summary>H2 looks this far before an outage signal for a burst.</summary>
    public static readonly TimeSpan BurstBeforeOutage = TimeSpan.FromMinutes(30);

    /// <summary>H2 looks this far after an outage signal for a burst.</summary>
    public static readonly TimeSpan BurstAfterOutage = TimeSpan.FromHours(2);

    /// <summary>How far consecutive scheduled windows must overlap for a template to see its whole correlation.</summary>
    public static TimeSpan OverlapFor(string template)
        => template == HuntTemplates.OutageAuthBurst ? BurstBeforeOutage + BurstAfterOutage : EgressWithin;

    private async Task<IReadOnlyList<HuntFinding>> HuntOutageAuthBurstAsync(Scan scan, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var signals = (await QueryAllAsync(scan, "outage OR degraded", from, to, ct).ConfigureAwait(false))
            .Where(e => ContainsAny(e.EventName, "OUTAGE", "DEGRADED", "SERVICE_HEALTH", "SERVICEHEALTH") ||
                        ContainsAny(e.PayloadSanitized, "outage", "degraded", "service health"))
            .ToList();
        if (signals.Count == 0)
        {
            return Array.Empty<HuntFinding>();
        }

        DateTimeOffset baselineStart = from - Baseline;
        var failures = await QueryAllAsync(scan, "event:AUTH.FAILED OR event:AUTH.FAILURE", baselineStart, to, ct).ConfigureAwait(false);
        var counts = failures.GroupBy(e => Bucket(e.TimestampUtc, baselineStart)).ToDictionary(g => g.Key, g => g.ToList());
        long firstWindowBucket = Bucket(from, baselineStart);
        var baseline = Enumerable.Range(0, (int)firstWindowBucket).Select(b => (double)(counts.TryGetValue(b, out var l) ? l.Count : 0)).ToList();
        double mean = baseline.Count == 0 ? 0 : baseline.Average();
        double std = baseline.Count == 0 ? 0 : Math.Sqrt(baseline.Sum(c => (c - mean) * (c - mean)) / baseline.Count);
        var bursts = counts.Where(kv => kv.Key >= firstWindowBucket && kv.Value.Count >= BurstMinCount && (kv.Value.Count - mean) / Math.Max(std, 1.0) >= BurstZ)
            .ToDictionary(kv => kv.Key, kv => kv.Value);

        var anomalies = (await QueryAllAsync(scan, "oauth OR consent OR phish OR phishing", from, to, ct).ConfigureAwait(false))
            .Where(e => ContainsAny(e.EventName, "OAUTH", "CONSENT", "PHISH"))
            .ToList();

        var findings = new List<HuntFinding>();
        foreach (var service in signals.GroupBy(s => string.IsNullOrWhiteSpace(s.ApplicationName) ? "cloud-service" : s.ApplicationName, StringComparer.OrdinalIgnoreCase))
        {
            // One window per outage signal, merged only where they overlap: a burst in the gap between two outages is
            // not near either of them.
            foreach (var (windowStart, windowEnd, windowSignals) in MergedWindows(service.OrderBy(s => s.TimestampUtc).ToList()))
            {
                ct.ThrowIfCancellationRequested();
                // A burst counts only with its failures inside the outage window: a qualifying bucket that merely overlaps
                // the window edge is re-scored on the events within it.
                var burstEvents = bursts.Values
                    .Select(events => events.Where(e => e.TimestampUtc >= windowStart && e.TimestampUtc <= windowEnd).ToList())
                    .Where(inWindow => inWindow.Count >= BurstMinCount && (inWindow.Count - mean) / Math.Max(std, 1.0) >= BurstZ)
                    .SelectMany(inWindow => inWindow).ToList();
                if (burstEvents.Count == 0)
                {
                    continue;
                }

                var related = anomalies.Where(a => a.TimestampUtc >= windowStart && a.TimestampUtc <= windowEnd).ToList();
                // Every kind of evidence gets slots within the cap: outage signals, anomalies, then the burst itself.
                var evidence = windowSignals.Select(s => s.LogId).Take(10)
                    .Concat(related.Select(r => r.LogId).Take(10))
                    .ToList();
                evidence.AddRange(burstEvents.Select(e => e.LogId).Take(50 - evidence.Count));
                findings.Add(new HuntFinding
                {
                    Template = HuntTemplates.OutageAuthBurst,
                    Summary = $"{service.Key}: outage signal with an AUTH.FAILED burst ({burstEvents.Count} failures, baseline {mean.ToString("0.0", CultureInfo.InvariantCulture)} per {BurstBucket.TotalMinutes:0} min)" +
                              (related.Count > 0 ? $" and {related.Count} OAuth/phishing anomalies in the same window." : "."),
                    Entity = service.Key,
                    FirstSeenUtc = new[] { windowSignals.Min(s => s.TimestampUtc), burstEvents.Min(e => e.TimestampUtc) }.Min(),
                    LastSeenUtc = new[] { windowSignals.Max(s => s.TimestampUtc), burstEvents.Max(e => e.TimestampUtc) }.Max(),
                    EvidenceLogIds = evidence.Distinct().ToList()
                });
            }
        }

        return findings;
    }

    private static IEnumerable<(DateTimeOffset Start, DateTimeOffset End, List<TumLogEntry> Signals)> MergedWindows(List<TumLogEntry> sorted)
    {
        DateTimeOffset start = sorted[0].TimestampUtc - BurstBeforeOutage, end = sorted[0].TimestampUtc + BurstAfterOutage;
        var members = new List<TumLogEntry> { sorted[0] };
        foreach (var s in sorted.Skip(1))
        {
            if (s.TimestampUtc - BurstBeforeOutage <= end)
            {
                end = s.TimestampUtc + BurstAfterOutage > end ? s.TimestampUtc + BurstAfterOutage : end;
                members.Add(s);
                continue;
            }

            yield return (start, end, members);
            start = s.TimestampUtc - BurstBeforeOutage;
            end = s.TimestampUtc + BurstAfterOutage;
            members = new List<TumLogEntry> { s };
        }

        yield return (start, end, members);
    }

    // ---------------- helpers ----------------

    private sealed class Scan
    {
        /// <summary>Findings as they are completed: a run that fails part-way still records what it already did.</summary>
        public readonly List<HuntFinding> Findings = new();
        public long Scanned;
        public bool Truncated;
        public string Backend = string.Empty;
    }

    private async Task<List<TumLogEntry>> QueryAllAsync(Scan scan, string query, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var all = new List<TumLogEntry>();
        for (int offset = 0; ; offset += PageSize)
        {
            if (offset >= MaxRowsPerQuery)
            {
                scan.Truncated = true;
                break;
            }

            var page = await _store.QueryAsync(new EventQueryRequest { Query = query, FromUtc = from, ToUtc = to, Limit = PageSize, Offset = offset }, ct).ConfigureAwait(false);
            scan.Backend = page.Backend;
            all.AddRange(page.Items);
            scan.Scanned += page.Items.Count;
            if (page.Items.Count < PageSize)
            {
                break;
            }
        }

        return all;
    }

    /// <summary>The host the event happened on; both sides of an H1 pair need it (agent-ingested logs carry it).</summary>
    private static string? HostOf(TumLogEntry e)
        => e.Attributes != null && e.Attributes.TryGetValue(TumLogAttributes.Hostname, out var h) && !string.IsNullOrWhiteSpace(h) ? h.Trim() : null;

    /// <summary>The destination in one canonical spelling when it is globally reachable, else null.</summary>
    private static string? PublicDestination(TumLogEntry e)
    {
        if (e.Attributes == null || !e.Attributes.TryGetValue(TumLogAttributes.DestinationIp, out var d) || !IPAddress.TryParse(d?.Trim(), out var ip))
        {
            return null;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        return IsGloballyReachable(ip) ? ip.ToString() : null;
    }

    private static long BodyBytes(TumLogEntry e)
    {
        if (e.Attributes == null)
        {
            return 0;
        }

        foreach (string key in new[] { TumLogAttributes.BytesReceived, "request_length" })
        {
            if (e.Attributes.TryGetValue(key, out var v) && long.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out long n))
            {
                return n;
            }
        }

        return 0;
    }

    private static bool IsAppEndpoint(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        int q = path.IndexOf('?');
        string p = q >= 0 ? path[..q] : path;
        return AppEndpointSuffixes.Any(s => p.EndsWith(s, StringComparison.OrdinalIgnoreCase));
    }

    // IANA special-purpose ranges that are not globally reachable (private, shared/CGNAT, loopback, link-local,
    // documentation, benchmarking, protocol assignments, multicast, reserved).
    private static readonly IPNetwork[] NotGlobal =
    [
        IPNetwork.Parse("0.0.0.0/8"), IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("100.64.0.0/10"), IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"), IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.0.0.0/24"), IPNetwork.Parse("192.0.2.0/24"),
        IPNetwork.Parse("192.168.0.0/16"), IPNetwork.Parse("198.18.0.0/15"), IPNetwork.Parse("198.51.100.0/24"), IPNetwork.Parse("203.0.113.0/24"),
        IPNetwork.Parse("224.0.0.0/4"), IPNetwork.Parse("240.0.0.0/4"),
        IPNetwork.Parse("::/128"), IPNetwork.Parse("::1/128"), IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fe80::/10"),
        IPNetwork.Parse("2001:db8::/32"), IPNetwork.Parse("ff00::/8"), IPNetwork.Parse("64:ff9b:1::/48")
    ];

    private static bool IsGloballyReachable(IPAddress ip) => !NotGlobal.Any(n => n.Contains(ip));

    private static bool ContainsAny(string? text, params string[] needles)
        => !string.IsNullOrEmpty(text) && needles.Any(n => text.Contains(n, StringComparison.OrdinalIgnoreCase));

    private static long Bucket(DateTimeOffset at, DateTimeOffset origin) => (long)Math.Floor((at - origin) / BurstBucket);

    private static DateTimeOffset BucketStart(long bucket, DateTimeOffset origin) => origin + bucket * BurstBucket;

    private void LoadRuns()
    {
        IEnumerable<string> lines;
        try
        {
            if (!File.Exists(_runsFile))
            {
                return;
            }

            lines = File.ReadLines(_runsFile).TakeLast(MaxRunsKept).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The rest of the SIEM must still start: the history is shown empty and the problem is logged.
            _logger.LogError(ex, "Could not read the hunt run history {File}; continuing without it", _runsFile);
            return;
        }

        foreach (string line in lines)
        {
            try
            {
                if (AotJson.Deserialize<HuntRunRecord>(line) is { } run)
                {
                    _runs.Add(run);
                }
            }
            catch (System.Text.Json.JsonException)
            {
                _logger.LogWarning("Skipping an unreadable hunt run record in {File}", _runsFile);
            }
        }
    }

    private void Persist(HuntRunRecord record)
    {
        lock (_lock)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_runsFile))!);
                bool created = !File.Exists(_runsFile);
                var options = new FileStreamOptions { Mode = FileMode.Append, Access = FileAccess.Write, Share = FileShare.Read };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;   // owner-only from the first byte
                }

                record.AuditPersisted = true;
                using (var stream = new FileStream(_runsFile, options))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
                {
                    writer.Write(AotJson.Serialize(record) + "\n");
                }

                if (created)
                {
                    OutboundHttpSecurity.RestrictUnixFilePermissions(_runsFile);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The detection result stands, but the caller must see it was not durably recorded.
                record.AuditPersisted = false;
                _logger.LogError(ex, "Could not persist hunt run {RunId}", record.Id);
            }

            _runs.Add(record);
            if (_runs.Count > MaxRunsKept)
            {
                _runs.RemoveRange(0, _runs.Count - MaxRunsKept);
            }
        }
    }
}

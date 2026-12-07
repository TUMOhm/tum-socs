// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Cross-border data residency guard for a regional node.
/// <list type="bullet">
/// <item>Pre-flight: every configured outbound destination (AI provider, alert channels) is classified against the
/// node's home region from operator-declared host regions (Siem:Residency:DestinationRegions); cross-region or
/// unclassified destinations are flagged with remediation guidance.</item>
/// <item>Rollup: the only cross-border export is a schema-allowlisted daily aggregate. Actors are counted through
/// HMAC-SHA256 with a region-held salt (Siem:Residency:RollupSalt) that never leaves the node, so other regions can
/// trend unique actors without receiving identities. No salt, no rollup.</item>
/// </list>
/// ponytail: runtime alerting on cross-region routing and federated pushdown queries are not built; regions are
/// declared by the operator, not geolocated.
/// </summary>
public sealed class ResidencyGuardService : IResidencyGuardService
{
    public const int SampleSize = 10_000;

    public static readonly IReadOnlyList<string> SchemaAllowlist =
        ["date", "events", "bySeverity", "byCategory", "securityThreats", "piiRedactions", "uniqueActors (keyed hash count)"];

    private readonly IConfiguration _configuration;
    private readonly IAiThreatAnalyzerService _ai;
    private readonly IAlertChannelManagerService _channels;
    private readonly ITamperProofLogStorage _ledger;
    private readonly TimeProvider _time;
    private readonly int _readLimit;
    private readonly IEventQueryEngine _query;

    public const int BreakGlassMaxEvents = 100;
    public const int MinJustificationLength = 20;

    public ResidencyGuardService(IConfiguration configuration, IAiThreatAnalyzerService ai, IAlertChannelManagerService channels,
        ITamperProofLogStorage ledger, TimeProvider? timeProvider = null, TumLogOptions? logOptions = null, IEventQueryEngine? queryEngine = null)
    {
        _query = queryEngine ?? new Tum.Trust.Security.Infrastructure.Query.EventQueryEngine();
        // Ask for exactly what the storage can serve, so "fewer than asked" really means "the whole ledger".
        _readLimit = Math.Min(SampleSize, Math.Max(1, logOptions?.RecentEntryCacheSize ?? new TumLogOptions().RecentEntryCacheSize));
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _ai = ai ?? throw new ArgumentNullException(nameof(ai));
        _channels = channels ?? throw new ArgumentNullException(nameof(channels));
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _time = timeProvider ?? TimeProvider.System;
    }

    private string HomeRegion => (_configuration["Siem:Residency:HomeRegion"] ?? "UNSET").Trim().ToUpperInvariant();

    public ResidencyCheckResponse Check()
    {
        var declared = _configuration.GetSection("Siem:Residency:DestinationRegions").GetChildren()
            .ToDictionary(c => c.Key.Trim().ToLowerInvariant(), c => (c.Value ?? string.Empty).Trim().ToUpperInvariant());
        bool rollupOnly = _configuration.GetValue("Siem:Residency:AnonymizedRollupOnly", false);

        var destinations = new List<ResidencyDestinationDto>();
        var ai = _ai.GetConfig();
        if (ai.Enabled)
        {
            destinations.Add(Classify("ai-provider", ai.BaseUrl, declared, rollupOnly));
        }

        foreach (var channel in _channels.GetChannels().Where(c => c.Enabled))
        {
            destinations.Add(Classify($"alert-channel:{channel.Name}", channel.EndpointUrlMasked, declared, rollupOnly));
        }

        return new ResidencyCheckResponse
        {
            HomeRegion = HomeRegion,
            AnonymizedRollupOnly = rollupOnly,
            Destinations = destinations,
            Warnings = destinations.Count(d => d.Status != "ok") + (HomeRegion == "UNSET" ? 1 : 0),
            OrganizationalObligations =
            [
                "A DPIA for each cross-border transfer (Thai PDPA Sec 28-29, GDPR Art. 35).",
                "Standard contractual clauses or binding corporate rules with the receiving entity.",
                "A 72-hour breach notification process for personal data that left the region.",
                "Raw logs and WORM evidence stay in-region to meet Thai Computer Crime Act Sec 26 retention."
            ]
        };
    }

    private ResidencyDestinationDto Classify(string source, string url, Dictionary<string, string> declared, bool rollupOnly)
    {
        string host = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host.ToLowerInvariant() : string.Empty;
        if (host.Length == 0)
        {
            return new ResidencyDestinationDto { Source = source, Host = "(unparseable)", Status = "unclassified", Guidance = "Set a valid endpoint URL so its region can be checked." };
        }

        if (host == "localhost" || (IPAddress.TryParse(host, out var ip) && (IPAddress.IsLoopback(ip) || IsPrivate(ip))))
        {
            return new ResidencyDestinationDto { Source = source, Host = host, Region = "local", Status = "ok", Guidance = "Stays on this node's network." };
        }

        string? region = declared.GetValueOrDefault(host) ?? declared.FirstOrDefault(kv => kv.Key.StartsWith("*.", StringComparison.Ordinal) && host.EndsWith(kv.Key[1..], StringComparison.Ordinal)).Value;
        if (region == null)
        {
            return new ResidencyDestinationDto
            {
                Source = source, Host = host, Status = "unclassified",
                Guidance = $"Declare this host's region under Siem:Residency:DestinationRegions:{host}; until then treat it as cross-border."
            };
        }

        if (region == HomeRegion)
        {
            return new ResidencyDestinationDto { Source = source, Host = host, Region = region, Status = "ok", Guidance = "In the home region." };
        }

        return new ResidencyDestinationDto
        {
            Source = source, Host = host, Region = region, Status = "cross-region",
            Guidance = rollupOnly
                ? $"{region} is outside {HomeRegion}: only the anonymized rollup may go there; stop sending raw events or AI prompts to this destination."
                : $"{region} is outside {HomeRegion} and AnonymizedRollupOnly is off: complete a DPIA and SCC/BCR, or use an in-region endpoint, or enable the local scrubber and rollup-only mode."
        };
    }

    public async Task<ResidencyRollupResponse> BuildRollupAsync(int days, CancellationToken cancellationToken = default)
    {
        string salt = _configuration["Siem:Residency:RollupSalt"] ?? string.Empty;
        if (salt.Length < 16)
        {
            throw new InvalidOperationException("Siem:Residency:RollupSalt (at least 16 characters, kept in-region) is required for an anonymized rollup.");
        }

        int window = Math.Clamp(days, 1, 90);
        DateTimeOffset now = _time.GetUtcNow();
        var snapshot = await _ledger.VerifyChainWithRecentEntriesAsync(_readLimit, cancellationToken).ConfigureAwait(false);
        byte[] key = Encoding.UTF8.GetBytes(salt);

        var dayRows = snapshot.RecentEntries
            .Where(e => e.TimestampUtc > now.AddDays(-window) && e.TimestampUtc <= now)
            .GroupBy(e => DateOnly.FromDateTime(e.TimestampUtc.UtcDateTime))
            .OrderBy(g => g.Key)
            .Select(g => new ResidencyRollupDayDto
            {
                Date = g.Key,
                Events = g.Count(),
                BySeverity = g.GroupBy(e => Bucket(e.Severity)).ToDictionary(x => x.Key, x => x.Count()),
                ByCategory = g.GroupBy(e => e.Category.ToString()).ToDictionary(x => x.Key, x => x.Count()),
                SecurityThreats = g.Count(e => e.Category == LogCategory.SecurityThreat),
                PiiRedactions = g.Sum(e => e.PiiRedactedCount),
                UniqueActors = g.SelectMany(e => new[] { e.UserId, e.ClientIp })
                    .Where(a => !string.IsNullOrWhiteSpace(a))
                    .Select(a => Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(a!))))
                    .Distinct().Count()
            })
            .ToList();

        // The ledger serves its newest entries (bounded). Counts are totals only when the read holds the whole ledger.
        int sampled = snapshot.RecentEntries.Count;
        return new ResidencyRollupResponse
        {
            Region = HomeRegion,
            GeneratedAtUtc = now,
            EntriesSampled = sampled,
            OldestSampledUtc = sampled == 0 ? null : snapshot.RecentEntries.Min(e => e.TimestampUtc),
            Complete = sampled < _readLimit || snapshot.TotalEntryCount is { } total && total <= sampled,
            LedgerChainIntact = snapshot.ChainIntact,
            Days = dayRows,
            SchemaAllowlist = SchemaAllowlist
        };
    }

    public async Task<ResidencyPushdownResponse> PushdownAsync(string? query, int days, CancellationToken cancellationToken = default)
    {
        var (matches, window, complete) = await MatchAsync(query, days, cancellationToken).ConfigureAwait(false);
        var suppressed = new List<string>();
        Dictionary<string, int> Kept(string dimension, IEnumerable<IGrouping<string, TumLogEntry>> groups)
        {
            var kept = new Dictionary<string, int>();
            foreach (var g in groups)
            {
                if (g.Count() >= ResidencyPushdownResponse.MinBucket)
                {
                    kept[g.Key] = g.Count();
                }
                else
                {
                    suppressed.Add($"{dimension}:{g.Key}");
                }
            }

            return kept;
        }

        return new ResidencyPushdownResponse
        {
            Region = HomeRegion,
            Query = string.IsNullOrWhiteSpace(query) ? "*" : query.Trim(),
            Days = window,
            Total = matches.Count >= ResidencyPushdownResponse.MinBucket ? matches.Count : null,
            BySeverity = Kept("severity", matches.GroupBy(e => Bucket(e.Severity))),
            ByCategory = Kept("category", matches.GroupBy(e => e.Category.ToString())),
            ByDay = Kept("day", matches.GroupBy(e => DateOnly.FromDateTime(e.TimestampUtc.UtcDateTime).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture))),
            Suppressed = suppressed,
            Complete = complete
        };
    }

    public async Task<ResidencyBreakGlassResponse> BreakGlassAsync(ResidencyBreakGlassRequest request, string actor, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        string justification = (request.Justification ?? string.Empty).Trim();
        if (justification.Length < MinJustificationLength)
        {
            throw new ArgumentException($"Break-glass access needs a justification of at least {MinJustificationLength} characters.", nameof(request));
        }

        var (matches, window, _) = await MatchAsync(request.Query, request.Days, cancellationToken).ConfigureAwait(false);
        var returned = matches.OrderByDescending(e => e.TimestampUtc).Take(BreakGlassMaxEvents).ToList();

        // Recorded before anything is returned: if the audit write fails, no raw event leaves the service.
        var audit = new TumLogEntry
        {
            EventName = "RESIDENCY.BREAK_GLASS",
            Category = LogCategory.AuditTrail,
            Severity = "High",
            UserId = actor,
            ClientIp = "internal",
            PayloadSanitized = $"break-glass raw access by {actor}: query=\"{(string.IsNullOrWhiteSpace(request.Query) ? "*" : request.Query.Trim())}\" days={window} returned={returned.Count} of {matches.Count}; justification: {justification}"
        };
        await _ledger.AppendEntryAsync(audit, cancellationToken).ConfigureAwait(false);

        return new ResidencyBreakGlassResponse
        {
            AuditLogId = audit.LogId,
            Returned = returned.Count,
            Truncated = matches.Count > returned.Count,
            Events = returned
        };
    }

    private async Task<(List<TumLogEntry> Matches, int Window, bool Complete)> MatchAsync(string? query, int days, CancellationToken cancellationToken)
    {
        Func<TumLogEntry, bool> predicate;
        try
        {
            predicate = _query.CompilePredicate(string.IsNullOrWhiteSpace(query) ? "*" : query.Trim());
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new ArgumentException($"The query does not parse: {ex.Message}", nameof(query), ex);
        }

        int window = Math.Clamp(days, 1, 90);
        DateTimeOffset now = _time.GetUtcNow();
        var snapshot = await _ledger.VerifyChainWithRecentEntriesAsync(_readLimit, cancellationToken).ConfigureAwait(false);
        var matches = snapshot.RecentEntries
            .Where(e => e.TimestampUtc > now.AddDays(-window) && e.TimestampUtc <= now && !string.Equals(e.EventName, "RESIDENCY.BREAK_GLASS", StringComparison.Ordinal))
            .Where(predicate)
            .ToList();
        int sampled = snapshot.RecentEntries.Count;
        bool complete = sampled < _readLimit || snapshot.TotalEntryCount is { } total && total <= sampled;
        return (matches, window, complete);
    }

    /// <summary>Only the standard severity names cross the border; anything free-form becomes "Other".</summary>
    private static string Bucket(string severity) => severity switch
    {
        "Critical" or "High" or "Medium" or "Low" or "Warning" or "Information" or "Informational" => severity,
        _ => "Other"
    };

    private static bool IsPrivate(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return b.Length == 4
            ? b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)
            : ip.IsIPv6UniqueLocal || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal;   // RFC 4193 fc00::/7, fe80::/10
    }
}

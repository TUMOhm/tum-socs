// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Risk-based alerting per identity: each risky event (a Sigma match or a risk score of at least
/// <see cref="MinEventRisk"/>) adds its risk to the identity it names (UserId), summed over a rolling
/// <see cref="Window"/>. An identity that crosses <see cref="Threshold"/> raises one RBA alert per window, so many
/// individually low-severity signals about the same account surface as one prioritized case.
/// ponytail: in memory per instance (capped at <see cref="MaxIdentities"/>, oldest evicted); persisting the
/// contributions to ClickHouse is the upgrade path for multi-replica scoring and multi-day windows.
/// </summary>
public sealed class IdentityRiskScorer : IIdentityRiskView
{
    public const double Threshold = 150;
    public const double MinEventRisk = 40;
    public const int MaxIdentities = 100_000;
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);

    private static readonly Regex NonHuman = new(
        @"^(svc[-_]|sa[-_]|app[:/-]|spn[:/-]|client[_-]?id[:=]|system:serviceaccount:)|(\$|[-_]svc|[-_]bot|[-_]sa)$|@.*\.iam\.gserviceaccount\.com$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    /// <summary>Contributions kept per identity: the score saturates long before this, so it bounds memory and work.</summary>
    public const int MaxContributionsPerIdentity = 10_000;

    /// <summary>How far ahead of the clock an event time is trusted; later claims are clamped to now + this.</summary>
    public static readonly TimeSpan MaxFutureSkew = TimeSpan.FromMinutes(5);

    private sealed record Contribution(DateTimeOffset At, double Risk, string? Rule);

    /// <summary>
    /// One identity's window: contributions sorted by event time (late events are inserted in place), with the score
    /// and per-rule totals maintained incrementally as contributions enter and expire.
    /// </summary>
    private sealed class Entity
    {
        public readonly List<Contribution> Contributions = new();
        public readonly Dictionary<string, double> RuleRisk = new(StringComparer.Ordinal);
        public double Score;
        public DateTimeOffset LastSeen;
        public DateTimeOffset? AlertedUntil;

        public void Add(Contribution c)
        {
            int i = Contributions.Count;
            while (i > 0 && Contributions[i - 1].At > c.At)
            {
                i--;   // usually 0 steps: events arrive roughly in order
            }

            Contributions.Insert(i, c);
            Score += c.Risk;
            if (c.Rule != null)
            {
                RuleRisk[c.Rule] = RuleRisk.GetValueOrDefault(c.Rule) + c.Risk;
            }
        }

        /// <summary>Drops contributions outside the window ending at <paramref name="now"/> (and any over the cap).</summary>
        public void Trim(DateTimeOffset now)
        {
            int drop = 0;
            while (drop < Contributions.Count &&
                   (now - Contributions[drop].At > Window || Contributions.Count - drop > MaxContributionsPerIdentity))
            {
                var c = Contributions[drop++];
                Score -= c.Risk;
                if (c.Rule != null && (RuleRisk[c.Rule] -= c.Risk) <= 1e-9)
                {
                    RuleRisk.Remove(c.Rule);
                }
            }

            Contributions.RemoveRange(0, drop);
            if (Contributions.Count == 0)
            {
                Score = 0;   // no floating-point residue on an empty window
            }
        }
    }

    // Ordinal like the Sigma correlation group keys: "Alice" and "alice" are different identities unless a source folds them.
    private readonly Dictionary<string, Entity> _entities = new(StringComparer.Ordinal);
    private readonly object _lock = new();
    private readonly TimeProvider _time;

    public IdentityRiskScorer(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    /// <summary>Adds the event's risk to its identity; returns the identity's state when this event crosses the threshold.</summary>
    public IdentityRiskDto? Observe(TumLogEntry entry, IReadOnlyList<SigmaMatchResult> matches, double riskScore)
    {
        string? identity = string.IsNullOrWhiteSpace(entry.UserId) ? null : entry.UserId.Trim();
        // Low/informational detections (e.g. the token-use base rule that only feeds a correlation) carry no risk here.
        matches = matches.Where(m => m.IsCorrelation || m.Level >= SigmaRuleLevel.Medium).ToList();
        if (identity == null || (matches.Count == 0 && riskScore < MinEventRisk))
        {
            return null;
        }

        // A forged future time would become the identity's window end and expire its real history: clamp it.
        DateTimeOffset clock = _time.GetUtcNow();
        DateTimeOffset at = entry.TimestampUtc == default ? clock : entry.TimestampUtc;
        if (at > clock + MaxFutureSkew)
        {
            at = clock + MaxFutureSkew;
        }

        string? rule = matches.OrderByDescending(m => m.IsCorrelation).Select(m => m.RuleTitle).FirstOrDefault();

        lock (_lock)
        {
            if (!_entities.TryGetValue(identity, out var entity))
            {
                if (_entities.Count >= MaxIdentities)
                {
                    foreach (var key in _entities.OrderBy(kv => kv.Value.LastSeen).Take(MaxIdentities / 10).Select(kv => kv.Key).ToList())
                    {
                        _entities.Remove(key);
                    }
                }

                entity = new Entity();
                _entities[identity] = entity;
            }

            // Window end: the newest event seen for this identity, so a late event can't pull expired history back in.
            DateTimeOffset now = at > entity.LastSeen ? at : entity.LastSeen;
            entity.LastSeen = now;
            entity.Add(new Contribution(at, Math.Max(riskScore, matches.Count > 0 ? MinEventRisk : 0), rule));
            entity.Trim(now);

            if (entity.Score >= Threshold && (entity.AlertedUntil is null || now > entity.AlertedUntil))
            {
                entity.AlertedUntil = now + Window;   // one RBA alert per identity per window
                return Snapshot(identity, entity);
            }

            return null;
        }
    }

    /// <summary>
    /// Lifts the per-window suppression that <paramref name="alert"/> (a state <see cref="Observe"/> returned) set,
    /// after that alert reached no channel, so the identity's next risky event alerts again. A newer alert's
    /// suppression is left alone.
    /// </summary>
    public void ReleaseAlert(IdentityRiskDto alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        lock (_lock)
        {
            if (_entities.TryGetValue(alert.Identity, out var entity) && entity.AlertedUntil == alert.LastSeenUtc + Window)
            {
                entity.AlertedUntil = null;
            }
        }
    }

    /// <summary>
    /// Identities active within the window of the wall clock, highest risk first. Read-only: each identity's score is
    /// its window ending at its newest event (the same reference Observe uses), so reading never changes what a later
    /// event counts.
    /// </summary>
    public IReadOnlyList<IdentityRiskDto> Top(int limit = 50)
    {
        DateTimeOffset now = _time.GetUtcNow();
        lock (_lock)
        {
            return _entities
                .Where(kv => kv.Value.Contributions.Count > 0 && now - kv.Value.LastSeen <= Window)
                .OrderByDescending(kv => kv.Value.Score)
                .Take(Math.Clamp(limit, 1, 500))
                .Select(kv => Snapshot(kv.Key, kv.Value))
                .ToList();
        }
    }

    public static string KindOf(string identity)
    {
        try
        {
            return NonHuman.IsMatch(identity) ? "non-human" : "human";
        }
        catch (RegexMatchTimeoutException)
        {
            return "human";
        }
    }

    private static IdentityRiskDto Snapshot(string identity, Entity entity)
    {
        double score = Math.Round(entity.Score, 1);
        return new IdentityRiskDto
        {
            Identity = identity,
            Kind = KindOf(identity),
            RiskScore = score,
            Contributions = entity.Contributions.Count,
            TopRules = entity.RuleRisk.OrderByDescending(kv => kv.Value).Take(5).Select(kv => kv.Key).ToList(),
            LastSeenUtc = entity.LastSeen,
            AboveThreshold = score >= Threshold
        };
    }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>Candidate rule(s) to backtest, and the bounds of the replay.</summary>
public sealed record SigmaBacktestRequest
{
    public const int DefaultMaxEvents = 50_000;

    public string Yaml { get; init; } = string.Empty;
    public DateTimeOffset? FromUtc { get; init; }
    public DateTimeOffset? ToUtc { get; init; }
    public int MaxEvents { get; init; } = DefaultMaxEvents;
    public int SampleLimit { get; init; } = 20;
}

public sealed record SigmaBacktestSample(string LogId, DateTimeOffset TimestampUtc, string EventName, string ClientIp, string RuleId);

public sealed record SigmaBacktestResult
{
    public int RulesCompiled { get; init; }
    public IReadOnlyList<string> RuleIds { get; init; } = Array.Empty<string>();
    public int EventsScanned { get; init; }

    /// <summary>The replay stopped at the event cap or the time budget before the end of the window.</summary>
    public bool Truncated { get; init; }

    public int MatchCount { get; init; }
    public IReadOnlyDictionary<string, int> MatchesByRule { get; init; } = new Dictionary<string, int>();
    public int BenignCorpusSize { get; init; }
    public int BenignMatches { get; init; }

    /// <summary>Share of the approved benign corpus the candidate fires on (a false-positive preview).</summary>
    public double? FalsePositiveRate { get; init; }

    public IReadOnlyList<SigmaBacktestSample> Samples { get; init; } = Array.Empty<SigmaBacktestSample>();
    public long DurationMs { get; init; }
}

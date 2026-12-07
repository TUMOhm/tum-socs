// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Detection-as-code dry run: compiles candidate Sigma YAML (detection and correlation documents) in an isolated
/// engine and replays sealed history through it in time order, plus the approved benign corpus. Nothing reaches the
/// live engine or alerting. Bounded by window, event cap and a wall-clock budget.
/// ponytail: replays the WORM ledger stream; a ClickHouse-side translation of the selections is the upgrade path for
/// windows of hundreds of millions of events.
/// </summary>
public sealed class SigmaBacktestService : ISigmaBacktestService
{
    public const int DefaultMaxEvents = SigmaBacktestRequest.DefaultMaxEvents;
    public const int HardMaxEvents = 500_000;
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(20);

    private readonly ITamperProofLogStorage _storage;
    private readonly ISigmaRuleLoaderService _loader;

    public SigmaBacktestService(ITamperProofLogStorage storage, ISigmaRuleLoaderService loader)
    {
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _loader = loader ?? throw new ArgumentNullException(nameof(loader));
    }

    /// <exception cref="ArgumentException">The YAML does not parse or compiles to no rule.</exception>
    public SigmaBacktestResult Run(SigmaBacktestRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.Yaml))
        {
            throw new ArgumentException("Candidate Sigma YAML is required.");
        }

        var sw = Stopwatch.StartNew();
        var sandbox = new SigmaRuleEngine();
        try
        {
            sandbox.RegisterRules(SigmaRuleParser.ParseYamlDocuments(request.Yaml));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new ArgumentException($"Candidate Sigma YAML is invalid: {ex.Message}", ex);
        }

        var rules = sandbox.GetRules();
        if (rules.Count == 0)
        {
            throw new ArgumentException("Candidate Sigma YAML compiled to no rule (unmapped fields or an invalid condition).");
        }

        int maxEvents = Math.Clamp(request.MaxEvents <= 0 ? DefaultMaxEvents : request.MaxEvents, 1, HardMaxEvents);
        int sampleLimit = Math.Clamp(request.SampleLimit, 0, 100);
        var byRule = new Dictionary<string, int>(StringComparer.Ordinal);
        var samples = new List<SigmaBacktestSample>();
        int scanned = 0, matches = 0;
        bool truncated = false;

        foreach (var entry in _storage.ReadSealedEntries())
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Budget first: a window that excludes most of the ledger must not scan it all unbounded.
            if (sw.Elapsed > Budget)
            {
                truncated = true;
                break;
            }

            if ((request.FromUtc is { } from && entry.TimestampUtc < from) || (request.ToUtc is { } to && entry.TimestampUtc > to))
            {
                continue;
            }

            if (scanned >= maxEvents)
            {
                truncated = true;
                break;
            }

            scanned++;
            foreach (var match in sandbox.Evaluate(entry))
            {
                matches++;
                byRule[match.RuleId] = byRule.TryGetValue(match.RuleId, out int n) ? n + 1 : 1;
                if (samples.Count < sampleLimit)
                {
                    samples.Add(new SigmaBacktestSample(entry.LogId, entry.TimestampUtc, entry.EventName, entry.ClientIp, match.RuleId));
                }
            }
        }

        // False-positive preview on the approved benign corpus, in a fresh sandbox (no correlation state carried over).
        var benign = _loader.GetBenignBaseline();
        var benignSandbox = new SigmaRuleEngine();
        benignSandbox.RegisterRules(SigmaRuleParser.ParseYamlDocuments(request.Yaml));
        int benignMatches = benign.Count(e => benignSandbox.Evaluate(e).Count > 0);

        return new SigmaBacktestResult
        {
            RulesCompiled = rules.Count,
            RuleIds = rules.Select(r => r.Id).ToList(),
            EventsScanned = scanned,
            Truncated = truncated,
            MatchCount = matches,
            MatchesByRule = byRule,
            BenignCorpusSize = benign.Count,
            BenignMatches = benignMatches,
            FalsePositiveRate = benign.Count == 0 ? null : Math.Round((double)benignMatches / benign.Count, 4),
            Samples = samples,
            DurationMs = sw.ElapsedMilliseconds
        };
    }
}

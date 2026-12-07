// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Purple-team rule synthesis: from the lab traces of an exercise, find the ones no enabled rule matched and draft one
/// clean-room Sigma rule per missed event type. Every draft goes through the AI rule gate (it must match its traces,
/// survive evasion and ReDoS checks, and stay silent on the benign corpus) and is staged experimental and disabled.
/// Only lab traces (attributes synthetic=true and purple_exercise_id) are accepted, so production data is never used.
/// Enabling a staged rule needs purple:operate.
/// </summary>
public sealed class PurpleRuleSynthesisService : IPurpleRuleSynthesisService
{
    public const string SynthesizedTag = "tum.provenance.purple-synthesized";
    public const int MaxTraces = 500;

    private static readonly Regex SafeEventName = new(@"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    private readonly ISigmaRuleEngine _liveEngine;
    private readonly ISigmaRuleLoaderService _loader;

    public PurpleRuleSynthesisService(ISigmaRuleEngine liveEngine, ISigmaRuleLoaderService loader)
    {
        _liveEngine = liveEngine ?? throw new ArgumentNullException(nameof(liveEngine));
        _loader = loader ?? throw new ArgumentNullException(nameof(loader));
    }

    public static bool IsLabTrace(TumLogEntry? e)
        => e?.Attributes is { } a
           && a.TryGetValue("synthetic", out string? synthetic) && string.Equals(synthetic, "true", StringComparison.OrdinalIgnoreCase)
           && a.TryGetValue("purple_exercise_id", out string? exercise) && !string.IsNullOrWhiteSpace(exercise);

    public PurpleSynthesisResult Synthesize(IReadOnlyList<TumLogEntry> traces)
    {
        ArgumentNullException.ThrowIfNull(traces);
        if (traces.Count == 0 || traces.Count > MaxTraces)
        {
            throw new ArgumentException($"Between 1 and {MaxTraces} lab traces are required.", nameof(traces));
        }

        if (!traces.All(IsLabTrace))
        {
            throw new ArgumentException("Only purple-lab traces (attributes synthetic=true and purple_exercise_id) can be synthesized from.", nameof(traces));
        }

        // Replay against a copy of the enabled detection rules: the live engine keeps correlation state, which lab
        // traces must not touch.
        var replay = new SigmaRuleEngine();
        foreach (var rule in _liveEngine.GetRules().Where(r => r.Enabled && r.Correlation == null))
        {
            replay.RegisterRule(rule);
        }

        var missed = traces.Where(t => replay.Evaluate(t).Count == 0).ToList();
        var result = new PurpleSynthesisResult { TracesReceived = traces.Count, TracesMissed = missed.Count };

        foreach (var group in missed.GroupBy(t => t.EventName ?? string.Empty, StringComparer.Ordinal))
        {
            if (!SafeEventName.IsMatch(group.Key))
            {
                result.Rejected.Add(new PurpleSynthesisRejection { EventName = group.Key, Reason = "Event name is empty or has characters a draft cannot use." });
                continue;
            }

            string id = DraftId(group.Key);
            if (_liveEngine.GetRules().Any(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase)))
            {
                // Re-staging would overwrite it, and switch it off again if an approver had enabled it.
                result.Rejected.Add(new PurpleSynthesisRejection { EventName = group.Key, Reason = $"A synthesized rule for this event type already exists ({id}), staged or enabled." });
                continue;
            }

            var samples = group.ToList();
            try
            {
                var staged = _loader.RegisterAiSuggestedFromYaml(Draft(group.Key, samples.Count), samples);
                result.Staged.Add(new PurpleSynthesizedRule { RuleId = staged.Id, Title = staged.Title, EventName = group.Key, Samples = samples.Count });
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
            {
                result.Rejected.Add(new PurpleSynthesisRejection { EventName = group.Key, Reason = ex.Message });
            }
        }

        return result;
    }

    /// <summary>A deterministic draft: one selection on the event name; the id is derived from it, so re-running an
    /// exercise does not stage duplicates.</summary>
    internal static string DraftId(string eventName)
        => new Guid(SHA256.HashData(Encoding.UTF8.GetBytes("purple-synthesized:" + eventName)).AsSpan(0, 16)).ToString();

    internal static string Draft(string eventName, int samples)
    {
        string id = DraftId(eventName);
        return $"""
            title: 'Purple Synthesized: {eventName}'
            id: {id}
            status: experimental
            description: 'Drafted by purple-team synthesis from {samples} lab trace(s) that no enabled rule matched. Review before enabling.'
            level: medium
            tags:
                - {SynthesizedTag}
            logsource:
                product: tumlog
                category: purple
            detection:
                selection:
                    EventName: '{eventName}'
                condition: selection
            """;
    }
}

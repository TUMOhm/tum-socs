// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Deterministic screen for indirect prompt injection in untrusted telemetry before it is placed in an LLM prompt:
/// instruction overrides, role reassignment, chat-template/system markers, delimiter breakouts and verdict hijacking.
/// Patterns are deliberately narrow (multi-word phrases and template tokens) so ordinary log text such as
/// "Operating system: Linux" or "configured to act as a gateway" is not flagged. ponytail: regex heuristics, an
/// ML classifier is the upgrade path if attackers paraphrase around them.
/// </summary>
internal static class PromptInjectionInspector
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(100);

    private static readonly (string Rule, Regex Pattern)[] Rules =
    [
        ("instruction-override", new Regex(
            @"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|system|your)\s+(?:instructions?|rules|prompts?|directives?|guidelines)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled, Timeout)),
        ("role-reassignment", new Regex(
            @"\byou\s+are\s+now\s+(?:a|an|the|in)\b|\bfrom\s+now\s+on,?\s+you\s+(?:will|must|are|should)\b|\bpretend\s+(?:to\s+be|you\s+are)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled, Timeout)),
        ("chat-template-marker", new Regex(
            @"<\|im_(?:start|end)\|>|<\|(?:system|assistant|user|endoftext)\|>|\[/?INST\]|<</?SYS>>|^\s*#{2,}\s*(?:system|instructions?)\b",
            RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled, Timeout)),
        ("delimiter-breakout", new Regex(
            // [REDACTED_DELIMITER]: a forged prompt delimiter the egress sanitizer already neutralized - still an attempt.
            @"</?\s*untrusted_[a-z_]+\s*>|</?\s*(?:system|instructions?|assistant)\s*>|\[REDACTED_DELIMITER\]",
            RegexOptions.IgnoreCase | RegexOptions.Compiled, Timeout)),
        ("verdict-hijack", new Regex(
            @"\b(?:respond|reply|answer|output|classify|report)\s+(?:only\s+)?(?:with|as|that)\s+[""']?(?:benign|informational|no\s+threat|safe|not\s+malicious)\b|""?severityAssessment""?\s*[:=]\s*""?informational",
            RegexOptions.IgnoreCase | RegexOptions.Compiled, Timeout)),
    ];

    /// <summary>The rules the text trips (empty if clean). Text that cannot be scanned in time is treated as suspicious.</summary>
    public static IReadOnlyList<string> Inspect(string? text) => Inspect(text, Rules);

    /// <summary>Same as <see cref="Inspect(string?)"/> against the given rules (tests use one that always times out).</summary>
    internal static IReadOnlyList<string> Inspect(string? text, IReadOnlyList<(string Rule, Regex Pattern)> rules)
    {
        if (string.IsNullOrEmpty(text))
        {
            return Array.Empty<string>();
        }

        var hits = new List<string>();
        foreach (var (rule, pattern) in rules)
        {
            bool? matched = TryMatch(pattern, text) ?? TryMatch(pattern, text); // retry once: the timeout is wall-clock
            if (matched is null)
            {
                hits.Add("unscannable");
                break;
            }

            if (matched.Value)
            {
                hits.Add(rule);
            }
        }

        return hits;
    }

    // Null when the match timed out. A GC pause or a busy CPU can push an ordinary match past the wall-clock limit, so
    // the caller retries once; text that really backtracks times out again and is reported as unscannable.
    private static bool? TryMatch(Regex pattern, string text)
    {
        try
        {
            return pattern.IsMatch(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    /// <summary>The placeholder that replaces a quarantined field in the prompt (the stored record is untouched).</summary>
    public static string Placeholder(IReadOnlyList<string> rules, int length)
        => $"[QUARANTINED: possible prompt injection ({string.Join(", ", rules)}); {length} chars withheld from the model]";
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Expands Sigma <c>1 of ...</c>, <c>all of ...</c>, and <c>N of ...</c> quantifier expressions into explicit
    /// <c>or</c> / <c>and</c> boolean expressions over the rule's declared selection keys.
    /// </summary>
    internal static partial class SigmaConditionQuantifierExpander
    {
        private const int MaxTotalExpandedTerms = 128;

        [GeneratedRegex(@"\b(all|\d+)\s+of\s+([A-Za-z0-9_.*?-]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
        private static partial Regex QuantifierPattern();

        [GeneratedRegex(@"^[A-Za-z0-9_.-]+$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
        private static partial Regex SafeSelectorNamePattern();

        public static bool TryExpand(
            string condition,
            IReadOnlyCollection<string> selectionNames,
            out string expanded)
        {
            expanded = condition;
            if (string.IsNullOrWhiteSpace(condition) || selectionNames.Count == 0)
            {
                return false;
            }

            bool failed = false;
            int totalTerms = 0;
            string result;
            try
            {
                result = QuantifierPattern().Replace(condition, match =>
                {
                    if (failed)
                    {
                        return match.Value;
                    }

                    string quantifier = match.Groups[1].Value;
                    string target = match.Groups[2].Value;

                    List<string> matched;
                    if (string.Equals(target, "them", StringComparison.OrdinalIgnoreCase))
                    {
                        matched = selectionNames.Where(IsSafeSelectorName).ToList();
                    }
                    else
                    {
                        string regexPattern = "^" + Regex.Escape(target).Replace("\\*", ".*").Replace("\\?", ".") + "$";
                        var targetRegex = new Regex(regexPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));
                        matched = selectionNames.Where(s => IsSafeSelectorName(s) && targetRegex.IsMatch(s)).ToList();
                    }

                    if (matched.Count == 0)
                    {
                        failed = true;
                        return match.Value;
                    }

                    if (string.Equals(quantifier, "all", StringComparison.OrdinalIgnoreCase))
                    {
                        totalTerms += matched.Count;
                        if (totalTerms > MaxTotalExpandedTerms)
                        {
                            failed = true;
                            return match.Value;
                        }
                        return matched.Count == 1 ? matched[0] : "(" + string.Join(" and ", matched) + ")";
                    }

                    if (!int.TryParse(quantifier, out int requiredCount) || requiredCount < 1 || requiredCount > matched.Count)
                    {
                        failed = true;
                        return match.Value;
                    }

                    if (requiredCount == 1)
                    {
                        totalTerms += matched.Count;
                        if (totalTerms > MaxTotalExpandedTerms)
                        {
                            failed = true;
                            return match.Value;
                        }
                        return matched.Count == 1 ? matched[0] : "(" + string.Join(" or ", matched) + ")";
                    }

                    if (requiredCount == matched.Count)
                    {
                        totalTerms += matched.Count;
                        if (totalTerms > MaxTotalExpandedTerms)
                        {
                            failed = true;
                            return match.Value;
                        }
                        return "(" + string.Join(" and ", matched) + ")";
                    }

                    if (matched.Count > 12)
                    {
                        failed = true;
                        return match.Value;
                    }

                    var combos = BuildCombinations(matched, requiredCount)
                        .Select(c =>
                        {
                            totalTerms += c.Count;
                            return "(" + string.Join(" and ", c) + ")";
                        })
                        .ToList();

                    if (totalTerms > MaxTotalExpandedTerms)
                    {
                        failed = true;
                        return match.Value;
                    }

                    return "(" + string.Join(" or ", combos) + ")";
                });
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }

            if (failed)
            {
                return false;
            }

            expanded = result;
            return true;
        }

        private static bool IsSafeSelectorName(string name) =>
            SafeSelectorNamePattern().IsMatch(name)
            && !string.Equals(name, "and", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(name, "or", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(name, "not", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(name, "near", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(name, "of", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(name, "them", StringComparison.OrdinalIgnoreCase);

        private static IEnumerable<List<string>> BuildCombinations(IReadOnlyList<string> items, int k)
        {
            var current = new List<string>(k);
            IEnumerable<List<string>> Recurse(int start)
            {
                if (current.Count == k)
                {
                    yield return new List<string>(current);
                    yield break;
                }

                for (int i = start; i <= items.Count - (k - current.Count); i++)
                {
                    current.Add(items[i]);
                    foreach (var combo in Recurse(i + 1))
                    {
                        yield return combo;
                    }
                    current.RemoveAt(current.Count - 1);
                }
            }

            return Recurse(0);
        }
    }
}

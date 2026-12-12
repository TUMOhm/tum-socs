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
    /// Expands Sigma <c>1 of ...</c> and <c>all of ...</c> quantifier expressions into explicit
    /// <c>or</c> / <c>and</c> boolean expressions over the rule's declared selection keys.
    /// </summary>
    internal static partial class SigmaConditionQuantifierExpander
    {
        [GeneratedRegex(@"\b(all|\d+)\s+of\s+([A-Za-z0-9_.*?-]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
        private static partial Regex QuantifierPattern();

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
            string result = QuantifierPattern().Replace(condition, match =>
            {
                if (failed)
                {
                    return match.Value;
                }

                string quantifier = match.Groups[1].Value;
                string target = match.Groups[2].Value;
                string joinOp = string.Equals(quantifier, "all", StringComparison.OrdinalIgnoreCase) ? " and " : " or ";

                List<string> matched;
                if (string.Equals(target, "them", StringComparison.OrdinalIgnoreCase))
                {
                    matched = selectionNames.ToList();
                }
                else
                {
                    string regexPattern = "^" + Regex.Escape(target).Replace("\\*", ".*").Replace("\\?", ".") + "$";
                    var targetRegex = new Regex(regexPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));
                    matched = selectionNames.Where(s => targetRegex.IsMatch(s)).ToList();
                }

                if (matched.Count == 0)
                {
                    failed = true;
                    return match.Value;
                }

                if (string.Equals(quantifier, "all", StringComparison.OrdinalIgnoreCase))
                {
                    return matched.Count == 1 ? matched[0] : "(" + string.Join(" and ", matched) + ")";
                }

                if (!int.TryParse(quantifier, out int requiredCount) || requiredCount < 1 || requiredCount > matched.Count)
                {
                    failed = true;
                    return match.Value;
                }

                if (requiredCount == 1)
                {
                    return matched.Count == 1 ? matched[0] : "(" + string.Join(" or ", matched) + ")";
                }

                if (requiredCount == matched.Count)
                {
                    return "(" + string.Join(" and ", matched) + ")";
                }

                // Cap combinatorial expansion to avoid exponential expression trees.
                if (matched.Count > 12)
                {
                    failed = true;
                    return match.Value;
                }

                var combos = BuildCombinations(matched, requiredCount)
                    .Select(c => "(" + string.Join(" and ", c) + ")");
                return "(" + string.Join(" or ", combos) + ")";
            });

            if (failed)
            {
                return false;
            }

            expanded = result;
            return true;
        }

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

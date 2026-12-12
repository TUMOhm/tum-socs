// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

public sealed class SigmaConditionQuantifierExpanderTests
{
    [Fact]
    public void TryExpand_ExpandsOneOfWildcardAndAllOfThem()
    {
        var selections = new[] { "selection_a", "selection_b", "filter_main" };

        Assert.True(SigmaConditionQuantifierExpander.TryExpand(
            "1 of selection_* and not filter_main",
            selections,
            out string oneOfExpanded));
        Assert.Equal("(selection_a or selection_b) and not filter_main", oneOfExpanded);

        Assert.True(SigmaConditionQuantifierExpander.TryExpand(
            "all of them",
            selections,
            out string allOfExpanded));
        Assert.Equal("(selection_a and selection_b and filter_main)", allOfExpanded);
    }

    [Fact]
    public void TryExpand_ExpandsNOfAndRejectsInvalidQuantifiers()
    {
        var selections = new[] { "selection_a", "selection_b", "selection_c" };

        Assert.True(SigmaConditionQuantifierExpander.TryExpand("2 of selection_*", selections, out string twoOf));
        Assert.Equal("((selection_a and selection_b) or (selection_a and selection_c) or (selection_b and selection_c))", twoOf);

        Assert.False(SigmaConditionQuantifierExpander.TryExpand("4 of selection_*", selections, out _));
        Assert.False(SigmaConditionQuantifierExpander.TryExpand("1 of missing_*", selections, out _));
        Assert.False(SigmaConditionQuantifierExpander.TryExpand("", selections, out _));
    }

    [Fact]
    public void TryExpand_EnforcesSafeSelectorNamesAndCombinationCaps()
    {
        // Reserved operator name or whitespace in selector name is excluded
        var unsafeSelections = new[] { "and", "bad selector", "selection_ok" };
        Assert.True(SigmaConditionQuantifierExpander.TryExpand("1 of them", unsafeSelections, out string safeOnly));
        Assert.Equal("selection_ok", safeOnly);

        // requiredCount == matched.Count expands to AND
        var two = new[] { "s1", "s2" };
        Assert.True(SigmaConditionQuantifierExpander.TryExpand("2 of s*", two, out string both));
        Assert.Equal("(s1 and s2)", both);

        // > 12 selections with N >= 2 is rejected by combinatorial cap
        var thirteen = Enumerable.Range(1, 13).Select(i => $"sel_{i}").ToArray();
        Assert.False(SigmaConditionQuantifierExpander.TryExpand("2 of sel_*", thirteen, out _));

        // > 128 total terms across repeated quantifiers is rejected by cumulative budget
        var ten = Enumerable.Range(1, 10).Select(i => $"sel_{i}").ToArray();
        string repeated = string.Join(" or ", Enumerable.Repeat("1 of sel_*", 14));
        Assert.False(SigmaConditionQuantifierExpander.TryExpand(repeated, ten, out _));
    }
}

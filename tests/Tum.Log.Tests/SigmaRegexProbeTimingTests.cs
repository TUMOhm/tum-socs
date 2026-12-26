// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class SigmaRegexProbeTimingTests
{
    private const string SafePattern = @"[\]a-z]{1,3}?(foo|bar)+[0-9]{1,1}";

    private static readonly long Slow = Stopwatch.Frequency; // one second of ticks
    private const long Fast = 0;

    // Fake clock: the validator reads it twice per probe run (start, end). Each run "takes" the next duration;
    // the last duration repeats once the list is exhausted.
    private static Func<long> Clock(params long[] runDurations)
    {
        long now = 0;
        int reads = 0;
        return () =>
        {
            if (reads++ % 2 == 1)
            {
                now += runDurations[Math.Min(reads / 2 - 1, runDurations.Length - 1)];
            }
            return now;
        };
    }

    [Fact]
    public void SingleSlowProbeRun_FromSchedulerJitter_IsNotRejected()
    {
        var result = SigmaRuleCompatibilityValidator.ValidateRegexSafety(SafePattern, Clock(Slow, Fast));
        Assert.True(result.IsAccepted, result.Reason);
    }

    [Fact]
    public void ConsistentlySlowProbe_IsStillRejected()
    {
        var result = SigmaRuleCompatibilityValidator.ValidateRegexSafety(SafePattern, Clock(Slow));
        Assert.False(result.IsAccepted);
        Assert.Equal("UnsafeRegex", result.SkipCode);
    }

    [Theory]
    [InlineData("(a|aa)+$")]
    [InlineData("(a+)+")]
    public void CatastrophicPattern_IsStillRejected(string pattern)
    {
        var result = SigmaRuleCompatibilityValidator.ValidateRegexSafety(pattern);
        Assert.False(result.IsAccepted);
        Assert.Equal("UnsafeRegex", result.SkipCode);
    }

    [Theory]
    [InlineData(@"[\]a-z]{1,3}?(foo|bar)+[0-9]{1,1}")]
    [InlineData(@"a\{1,bad\}b{2,}c+?\d")]
    public void BenignComplexPattern_IsAccepted(string pattern)
    {
        var result = SigmaRuleCompatibilityValidator.ValidateRegexSafety(pattern);
        Assert.True(result.IsAccepted, result.Reason);
    }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Tum.Siem.Infrastructure.Detection;
using Xunit;

namespace Tum.Log.Tests;

public class AiEgressRedactorContainsSecretTests
{
    [Fact]
    public void TextThatTimesOutEvenOnRetry_CountsAsContainingASecret()
    {
        // Nested quantifiers on a non-matching tail backtrack exponentially; 1 ms is always exceeded, both tries.
        var catastrophic = new Regex(@"^(a+)+$", RegexOptions.None, TimeSpan.FromMilliseconds(1));

        Assert.True(AiEgressRedactor.ContainsSecret(new string('a', 40) + "!", [catastrophic]));
    }

    [Fact]
    public void CleanAndDirtyPrompts_AreClassifiedByTheRealPatterns()
    {
        Assert.False(AiEgressRedactor.ContainsSecret("{\"eventName\":\"AUTH.LOGIN\",\"category\":\"Authorization:[REDACTED_CREDENTIAL]\"}"));
        Assert.True(AiEgressRedactor.ContainsSecret("note: api_key=sk-live-0123456789abcdefghij"));
    }
}

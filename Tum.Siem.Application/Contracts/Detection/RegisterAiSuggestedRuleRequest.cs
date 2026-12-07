// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>An AI-suggested Sigma rule plus the lab capture it must detect (<c>POST /api/sigma/rules?origin=ai-suggested</c>).</summary>
public sealed class RegisterAiSuggestedRuleRequest
{
    /// <summary>The rule YAML, as the model produced it (a surrounding Markdown code fence is allowed).</summary>
    public string? Yaml { get; init; }

    /// <summary>Events the rule must fire on: the traces it was written for.</summary>
    public List<TumLogEntry>? PositiveSamples { get; init; }
}

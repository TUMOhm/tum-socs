// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>Outcome of purple-team rule synthesis (<c>POST /api/sigma/purple/synthesize</c>).</summary>
public sealed class PurpleSynthesisResult
{
    public int TracesReceived { get; init; }

    /// <summary>Lab traces no enabled rule matched.</summary>
    public int TracesMissed { get; init; }

    /// <summary>Drafts that passed the AI rule gate, staged experimental and disabled.</summary>
    public List<PurpleSynthesizedRule> Staged { get; init; } = new();

    /// <summary>Missed event types for which no draft could be staged, with the gate's reason.</summary>
    public List<PurpleSynthesisRejection> Rejected { get; init; } = new();
}

public sealed class PurpleSynthesizedRule
{
    public string RuleId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string EventName { get; init; } = string.Empty;
    public int Samples { get; init; }
}

public sealed class PurpleSynthesisRejection
{
    public string EventName { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>The containment actions an AI analysis may recommend (anything else the model says is dropped).</summary>
public static class ContainmentActionKinds
{
    public const string IsolateHost = "isolate-host";
    public const string RevokeSession = "revoke-session";
    public const string BlockIndicator = "block-indicator";

    public static readonly IReadOnlyList<string> All = [IsolateHost, RevokeSession, BlockIndicator];
}

/// <summary>Lifecycle of a containment proposal. Only an authenticated, authorized analyst moves it out of Pending.</summary>
public static class ContainmentStatuses
{
    public const string Pending = "pending";
    public const string Rejected = "rejected";

    /// <summary>Approved, but no execution backend (SOAR) is configured: recorded, not executed.</summary>
    public const string ApprovedAwaitingExecutor = "approved-awaiting-executor";
    public const string Executed = "executed";
    public const string ExecutionFailed = "execution-failed";

    /// <summary>The executor was interrupted and may have partly run: reconcile with the backend; never re-executed automatically.</summary>
    public const string ExecutionInterrupted = "execution-interrupted";

    /// <summary>The target is an OT/ICS asset: alert only, never approvable or executable; an OT engineer decides by hand.</summary>
    public const string OtSafetyLocked = "ot-safety-locked";
}

/// <summary>An AI-recommended containment action and, once decided, who decided what and why.</summary>
public sealed record ContainmentProposalDto
{
    public string Id { get; init; } = string.Empty;
    public string Action { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string Status { get; init; } = ContainmentStatuses.Pending;

    /// <summary>SHA-256 over the recommendation and the analysis prompt it came from (audit evidence).</summary>
    public string RecommendationDigest { get; init; } = string.Empty;
    public string AnalysisPromptSha256 { get; init; } = string.Empty;
    public string ProposedBy { get; init; } = "ai";
    public string? RequestedBy { get; init; }
    public DateTimeOffset ProposedAtUtc { get; init; }

    /// <summary>What the action would touch, measured on recent telemetry (e.g. events from that host or IP).</summary>
    public string BlastRadius { get; init; } = string.Empty;
    public int BlastRadiusEventCount { get; init; }

    public string? DecidedBy { get; init; }
    public DateTimeOffset? DecidedAtUtc { get; init; }
    public string? Justification { get; init; }
    public string? Outcome { get; init; }
}

/// <summary>An analyst's approve/reject decision. A justification is mandatory.</summary>
public sealed record ContainmentDecisionRequest
{
    public string Justification { get; init; } = string.Empty;
}

/// <summary>What an execution backend (SOAR playbook) reports for an approved action.</summary>
public sealed record ContainmentExecutionResult(bool Succeeded, string Detail);

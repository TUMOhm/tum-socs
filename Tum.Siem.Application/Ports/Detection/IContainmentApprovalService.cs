// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Human-in-the-loop gate for AI-recommended containment: AI output only ever creates pending proposals; an
/// authenticated analyst approves (with justification) before anything is dispatched, and every decision is written to
/// the WORM ledger.
/// </summary>
public interface IContainmentApprovalService
{
    /// <summary>Turns the analysis' suggested actions into pending proposals (ids, digest, blast radius).</summary>
    Task<AiThreatAnalysisResponse> RegisterAsync(AiThreatAnalysisResponse analysis, string? requestedBy, CancellationToken cancellationToken = default);

    IReadOnlyList<ContainmentProposalDto> List(string? status = null);

    /// <exception cref="KeyNotFoundException">No such proposal.</exception>
    /// <exception cref="InvalidOperationException">Already decided.</exception>
    /// <exception cref="ArgumentException">Missing or invalid justification or actor.</exception>
    Task<ContainmentProposalDto> ApproveAsync(string id, string actor, string justification, CancellationToken cancellationToken = default);

    /// <inheritdoc cref="ApproveAsync"/>
    Task<ContainmentProposalDto> RejectAsync(string id, string actor, string justification, CancellationToken cancellationToken = default);
}

/// <summary>Executes an approved containment action (a SOAR playbook backend). Optional: without one, approvals are recorded only.</summary>
public interface IContainmentExecutor
{
    Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default);
}

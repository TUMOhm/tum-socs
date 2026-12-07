// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>SOAR containment playbooks: definitions, alert-triggered runs, analyst approval, SLA escalation.</summary>
public interface ISoarPlaybookService
{
    IReadOnlyList<SoarPlaybookDto> GetPlaybooks();

    /// <exception cref="ArgumentException">Invalid playbook.</exception>
    SoarPlaybookDto UpsertPlaybook(SoarPlaybookDto playbook, string actor);

    bool DeletePlaybook(string id, string actor);

    IReadOnlyList<SoarRunDto> GetRuns(string? status = null);

    /// <exception cref="KeyNotFoundException">No such run.</exception>
    /// <exception cref="InvalidOperationException">Not awaiting approval.</exception>
    /// <exception cref="ArgumentException">Missing actor or justification.</exception>
    Task<SoarRunDto> ApproveAsync(string runId, string actor, string justification, CancellationToken cancellationToken = default);

    /// <inheritdoc cref="ApproveAsync"/>
    Task<SoarRunDto> RejectAsync(string runId, string actor, string justification, CancellationToken cancellationToken = default);

    /// <summary>
    /// Records the automation's signed report of a webhook step (<paramref name="body"/> is the raw request body that
    /// <paramref name="signature"/> covers, with <paramref name="timestamp"/>). Written to the WORM ledger first; a
    /// redelivered identical report changes nothing.
    /// </summary>
    /// <exception cref="UnauthorizedAccessException">No signing key, a stale timestamp or a wrong signature.</exception>
    /// <exception cref="KeyNotFoundException">No such run or delivery.</exception>
    /// <exception cref="InvalidOperationException">The delivery already reported a different status.</exception>
    /// <exception cref="ArgumentException">Malformed body.</exception>
    Task<SoarRunDto> RecordCallbackAsync(string runId, string? timestamp, string? signature, string body, CancellationToken cancellationToken = default);
}

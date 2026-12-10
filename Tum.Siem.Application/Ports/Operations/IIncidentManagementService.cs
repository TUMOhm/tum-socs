// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.


using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Operations;
namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Service contract for managing security incident cases, assignment audit trails,
/// enforced lifecycle transitions, append-only investigation notes, and SLA policies.
/// </summary>
public interface IIncidentManagementService
{
    /// <summary>
    /// Lists security incidents with optional status, assignee, tier, and SLA filters plus aggregate counters.
    /// </summary>
    IncidentListResponse ListIncidents(
        string? statusFilter = null,
        string? assigneeFilter = null,
        string? tierFilter = null,
        string? slaFilter = null);

    /// <summary>
    /// Returns a single security incident case by ID, or <c>null</c> if not found.
    /// </summary>
    SecurityIncidentDto? GetIncident(string incidentId);

    /// <summary>
    /// Creates and persists a new security incident case.
    /// </summary>
    SecurityIncidentDto CreateIncident(CreateIncidentRequest request, string createdBy);

    /// <summary>
    /// Updates an existing incident's status, assignee, tier, severity, or appends a timeline note
    /// while enforcing lifecycle transitions and resolution reason rules.
    /// Returns <c>null</c> if the incident does not exist.
    /// </summary>
    SecurityIncidentDto? UpdateIncident(string incidentId, UpdateIncidentRequest request, string actor, bool selfAssignOnly = false);

    /// <summary>
    /// Assigns or reassigns an incident to an analyst user and/or tier queue (L1/L2/L3), recording an audit entry.
    /// Returns <c>null</c> if the incident does not exist.
    /// </summary>
    SecurityIncidentDto? AssignIncident(string incidentId, AssignIncidentRequest request, string actor, bool selfAssignOnly = false);

    /// <summary>
    /// Transitions an incident through the enforced lifecycle state machine.
    /// Closing transitions require a configured resolution reason code.
    /// Returns <c>null</c> if the incident does not exist.
    /// </summary>
    SecurityIncidentDto? TransitionIncident(string incidentId, TransitionIncidentRequest request, string actor);

    /// <summary>
    /// Appends an immutable investigation note stamped with actor and server UTC timestamp.
    /// Returns <c>null</c> if the incident does not exist.
    /// </summary>
    SecurityIncidentDto? AddNote(string incidentId, AddIncidentNoteRequest request, string actor);

    /// <summary>
    /// Returns the tenant-scoped incident SLA policy and configured resolution reason codes.
    /// </summary>
    IncidentSlaConfigDto GetSlaConfig();

    /// <summary>
    /// Validates and persists the tenant-scoped incident SLA policy and resolution reason codes.
    /// </summary>
    IncidentSlaConfigDto UpdateSlaConfig(UpdateIncidentSlaConfigRequest request, string actor);

    /// <summary>
    /// Evaluates active incidents against SLA targets and emits a one-time escalation event/alert for newly breached cases.
    /// Returns the number of incidents newly escalated.
    /// </summary>
    Task<int> EvaluateSlaBreachesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes a security incident case by ID.
    /// </summary>
    bool DeleteIncident(string incidentId);
}

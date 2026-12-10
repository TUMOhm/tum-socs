// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

[Authorize]
[ApiController]
[Route("api/incidents")]
[Produces("application/json")]
public sealed class IncidentsController : ControllerBase
{
    private readonly IIncidentManagementService _incidents;

    public IncidentsController(IIncidentManagementService incidents)
    {
        _incidents = incidents ?? throw new ArgumentNullException(nameof(incidents));
    }

    /// <summary>
    /// Lists security incidents with optional status, assignee, tier, and SLA filters.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(IncidentListResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult ListIncidents(
        [FromQuery] string? status = null,
        [FromQuery] string? assignee = null,
        [FromQuery] string? tier = null,
        [FromQuery] string? sla = null)
    {
        try
        {
            return Ok(_incidents.ListIncidents(status, assignee, tier, sla));
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident Filter",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Gets the tenant-scoped incident SLA policy and configured resolution reason codes.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsRead)]
    [HttpGet("sla-config")]
    [ProducesResponseType(typeof(IncidentSlaConfigDto), StatusCodes.Status200OK)]
    public IActionResult GetSlaConfig()
    {
        return Ok(_incidents.GetSlaConfig());
    }

    /// <summary>
    /// Updates the tenant-scoped incident SLA policy and resolution reason codes.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsManage)]
    [HttpPut("sla-config")]
    [ProducesResponseType(typeof(IncidentSlaConfigDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult UpdateSlaConfig([FromBody] UpdateIncidentSlaConfigRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid SLA Configuration Payload",
                Detail = "SLA configuration request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            string actor = ResolveActorUsername();
            return Ok(_incidents.UpdateSlaConfig(request, actor));
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid SLA Configuration",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Gets a single security incident case with SLA status, allowed transitions, notes, and audit history.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsRead)]
    [HttpGet("{incidentId}")]
    [ProducesResponseType(typeof(SecurityIncidentDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult GetIncident(string incidentId)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident ID",
                Detail = "An incidentId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var incident = _incidents.GetIncident(incidentId);
        if (incident == null)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Incident Not Found",
                Detail = $"No security incident found with ID '{incidentId}'.",
                Status = StatusCodes.Status404NotFound
            });
        }

        return Ok(incident);
    }

    /// <summary>
    /// Creates a new security incident case.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost]
    [ProducesResponseType(typeof(SecurityIncidentDto), StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    public IActionResult CreateIncident([FromBody] CreateIncidentRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident Payload",
                Detail = "Incident request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        string actor = ResolveActorUsername();
        if (!HasAdminOrLeadIncidentPermission())
        {
            if (!string.IsNullOrWhiteSpace(request.AssignedTo) &&
                !string.Equals(request.AssignedTo.Trim(), actor, StringComparison.OrdinalIgnoreCase))
            {
                return ForbiddenProblem("Assigning incidents to another analyst requires administrator or SOC lead permission.");
            }

            if (!string.IsNullOrWhiteSpace(request.AssignedTier))
            {
                return ForbiddenProblem("Assigning incidents to a tier queue requires administrator or SOC lead permission.");
            }
        }

        try
        {
            var created = _incidents.CreateIncident(request, actor);
            return Created($"/api/incidents/{created.IncidentId}", created);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident Payload",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Assigns or reassigns an incident to an analyst user and/or tier queue (L1/L2/L3).
    /// Analysts may self-assign unassigned cases; reassigning others or changing tier queues requires admin/lead permission.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("{incidentId}/assign")]
    [ProducesResponseType(typeof(SecurityIncidentDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult AssignIncident(string incidentId, [FromBody] AssignIncidentRequest? request)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident ID",
                Detail = "An incidentId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Assignment Payload",
                Detail = "Assignment request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        string actor = ResolveActorUsername();
        bool canReassignOthers = HasAdminOrLeadIncidentPermission();

        if (!canReassignOthers)
        {
            if (request.ClearAssignee || request.ClearTier || request.AssignedTier != null)
            {
                return ForbiddenProblem("Reassigning tiers or clearing assignments requires administrator or SOC lead permission.");
            }

            if (string.IsNullOrWhiteSpace(request.AssignedTo) ||
                !string.Equals(request.AssignedTo.Trim(), actor, StringComparison.OrdinalIgnoreCase))
            {
                return ForbiddenProblem("Analysts may only assign unassigned incidents to themselves; reassigning to others requires administrator or SOC lead permission.");
            }
        }

        var existing = _incidents.GetIncident(incidentId);
        if (existing == null)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Incident Not Found",
                Detail = $"No security incident found with ID '{incidentId}'.",
                Status = StatusCodes.Status404NotFound
            });
        }

        if (!canReassignOthers &&
            !string.IsNullOrWhiteSpace(existing.AssignedTo) &&
            !string.Equals(existing.AssignedTo, actor, StringComparison.OrdinalIgnoreCase))
        {
            return ForbiddenProblem("Reassigning an incident currently owned by another analyst requires administrator or SOC lead permission.");
        }

        try
        {
            var updated = _incidents.AssignIncident(incidentId, request, actor, selfAssignOnly: !canReassignOthers);
            if (updated == null)
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Incident Not Found",
                    Detail = $"No security incident found with ID '{incidentId}'.",
                    Status = StatusCodes.Status404NotFound
                });
            }

            return Ok(updated);
        }
        catch (IncidentConcurrencyConflictException ex)
        {
            return ConflictProblem(ex.Message);
        }
        catch (IncidentAssignmentDeniedException ex)
        {
            return ForbiddenProblem(ex.Message);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident Assignment",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Transitions an incident through the enforced lifecycle state machine.
    /// Closing to resolved or false_positive requires a configured resolutionReasonCode.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("{incidentId}/transition")]
    [ProducesResponseType(typeof(SecurityIncidentDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult TransitionIncident(string incidentId, [FromBody] TransitionIncidentRequest? request)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident ID",
                Detail = "An incidentId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Transition Payload",
                Detail = "Transition request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            string actor = ResolveActorUsername();
            var updated = _incidents.TransitionIncident(incidentId, request, actor);
            if (updated == null)
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Incident Not Found",
                    Detail = $"No security incident found with ID '{incidentId}'.",
                    Status = StatusCodes.Status404NotFound
                });
            }

            return Ok(updated);
        }
        catch (IncidentConcurrencyConflictException ex)
        {
            return ConflictProblem(ex.Message);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Lifecycle Transition",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Appends an immutable investigation note stamped with authenticated author and server UTC timestamp.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("{incidentId}/notes")]
    [ProducesResponseType(typeof(SecurityIncidentDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult AddNote(string incidentId, [FromBody] AddIncidentNoteRequest? request)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident ID",
                Detail = "An incidentId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Note Payload",
                Detail = "Note request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            string actor = ResolveActorUsername();
            var updated = _incidents.AddNote(incidentId, request, actor);
            if (updated == null)
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Incident Not Found",
                    Detail = $"No security incident found with ID '{incidentId}'.",
                    Status = StatusCodes.Status404NotFound
                });
            }

            return Ok(updated);
        }
        catch (IncidentConcurrencyConflictException ex)
        {
            return ConflictProblem(ex.Message);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Investigation Note",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Updates an incident's status, assignee, tier, severity, or appends a triage timeline note.
    /// Enforces lifecycle transitions, resolution reason codes, and fail-closed assignment RBAC.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPatch("{incidentId}")]
    [ProducesResponseType(typeof(SecurityIncidentDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult UpdateIncident(string incidentId, [FromBody] UpdateIncidentRequest? request)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident ID",
                Detail = "An incidentId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Update Payload",
                Detail = "Incident update request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        string actor = ResolveActorUsername();
        if ((request.AssignedTo != null || request.AssignedTier != null) && !HasAdminOrLeadIncidentPermission())
        {
            var existing = _incidents.GetIncident(incidentId);
            if (existing != null)
            {
                string? targetAssignee = request.AssignedTo != null
                    ? (string.IsNullOrWhiteSpace(request.AssignedTo) ? null : request.AssignedTo.Trim())
                    : existing.AssignedTo;
                string? targetTier = request.AssignedTier != null
                    ? (string.IsNullOrWhiteSpace(request.AssignedTier) ? null : request.AssignedTier.Trim())
                    : existing.AssignedTier;

                bool tierChanged = !string.Equals(existing.AssignedTier, targetTier, StringComparison.OrdinalIgnoreCase);
                bool assigneeChanged = !string.Equals(existing.AssignedTo, targetAssignee, StringComparison.OrdinalIgnoreCase);

                if (tierChanged)
                {
                    return ForbiddenProblem("Changing assignment tier queues requires administrator or SOC lead permission.");
                }

                if (assigneeChanged)
                {
                    bool selfAssignFromUnassigned =
                        string.IsNullOrWhiteSpace(existing.AssignedTo) &&
                        string.Equals(targetAssignee, actor, StringComparison.OrdinalIgnoreCase);
                    if (!selfAssignFromUnassigned)
                    {
                        return ForbiddenProblem("Reassigning incidents to or from other analysts requires administrator or SOC lead permission.");
                    }
                }
            }
        }

        try
        {
            var updated = _incidents.UpdateIncident(incidentId, request, actor, selfAssignOnly: !HasAdminOrLeadIncidentPermission());
            if (updated == null)
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Incident Not Found",
                    Detail = $"No security incident found with ID '{incidentId}'.",
                    Status = StatusCodes.Status404NotFound
                });
            }

            return Ok(updated);
        }
        catch (IncidentConcurrencyConflictException ex)
        {
            return ConflictProblem(ex.Message);
        }
        catch (IncidentAssignmentDeniedException ex)
        {
            return ForbiddenProblem(ex.Message);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident Update",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Pre-filled Thai notification draft for an incident: form=pdpa (PDPA s.37(4), 72 h) or form=csa (Cybersecurity Act,
    /// CII threat report). The organization completes and submits it; the SIEM never sends it.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsRead)]
    [HttpGet("{incidentId}/notification-draft")]
    [ProducesResponseType(typeof(ThaiBreachNotificationDraft), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult GetNotificationDraft(string incidentId, [FromQuery] string? form = null)
    {
        var incident = _incidents.GetIncident(incidentId);
        if (incident == null)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Incident Not Found",
                Detail = $"No security incident found with ID '{incidentId}'.",
                Status = StatusCodes.Status404NotFound
            });
        }

        var draft = ThaiBreachNotification.Build(incident, form ?? string.Empty);
        if (draft == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Form",
                Detail = $"form must be '{ThaiBreachNotification.PdpaForm}' or '{ThaiBreachNotification.CsaForm}'.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(draft);
    }

    /// <summary>
    /// Deletes a security incident case.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsDelete)]
    [HttpDelete("{incidentId}")]
    [ProducesResponseType(typeof(DeleteIncidentResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult DeleteIncident(string incidentId)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Incident ID",
                Detail = "An incidentId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (!_incidents.DeleteIncident(incidentId))
        {
            return NotFound(new ProblemDetails
            {
                Title = "Incident Not Found",
                Detail = $"No security incident found with ID '{incidentId}'.",
                Status = StatusCodes.Status404NotFound
            });
        }

        return Ok(new DeleteIncidentResponse
        {
            Deleted = true,
            IncidentId = incidentId.Trim()
        });
    }

    private string ResolveActorUsername()
    {
        return User?.FindFirstValue(ClaimTypes.Name)
            ?? User?.Identity?.Name
            ?? "operator";
    }

    private bool HasAdminOrLeadIncidentPermission()
    {
        if (User == null)
        {
            return false;
        }

        return User.HasClaim(SiemPermissions.ClaimType, SiemPermissions.SettingsManage)
            || User.HasClaim(SiemPermissions.ClaimType, SiemPermissions.IncidentsDelete);
    }

    private ObjectResult ConflictProblem(string detail)
    {
        return StatusCode(StatusCodes.Status409Conflict, new ProblemDetails
        {
            Title = "Incident Changed Concurrently",
            Detail = detail,
            Status = StatusCodes.Status409Conflict
        });
    }

    private ObjectResult ForbiddenProblem(string detail)
    {
        return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
        {
            Title = "Insufficient Incident Workflow Permission",
            Detail = detail,
            Status = StatusCodes.Status403Forbidden
        });
    }
}

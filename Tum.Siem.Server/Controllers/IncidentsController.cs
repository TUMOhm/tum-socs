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
    /// Lists security incidents with optional status filtering (?status=open|investigating|contained|resolved|false_positive).
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(IncidentListResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult ListIncidents([FromQuery] string? status = null)
    {
        try
        {
            return Ok(_incidents.ListIncidents(status));
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Status Filter",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Creates a new security incident case.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost]
    [ProducesResponseType(typeof(SecurityIncidentDto), StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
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

        try
        {
            string actor = ResolveActorUsername();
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
    /// Updates an incident's status, assignee, severity, or appends a triage timeline note.
    /// </summary>
    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPatch("{incidentId}")]
    [ProducesResponseType(typeof(SecurityIncidentDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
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

        try
        {
            string actor = ResolveActorUsername();
            var updated = _incidents.UpdateIncident(incidentId, request, actor);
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
        catch (ArgumentException ex)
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
        var incident = _incidents.ListIncidents().Items.FirstOrDefault(i => i.IncidentId == incidentId);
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
}

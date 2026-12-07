// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Human-in-the-loop approval of AI-recommended containment. Listing needs incidents:read; approving or rejecting needs
/// incidents:write, an authenticated operator and a justification. Every decision is written to the WORM ledger.
/// </summary>
[ApiController]
[Route("api/containment/proposals")]
[Produces("application/json")]
public sealed class ContainmentController : ControllerBase
{
    private readonly IContainmentApprovalService _containment;

    public ContainmentController(IContainmentApprovalService containment)
        => _containment = containment ?? throw new ArgumentNullException(nameof(containment));

    [Authorize(Policy = SiemPermissions.IncidentsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<ContainmentProposalDto>), StatusCodes.Status200OK)]
    public IActionResult List([FromQuery] string? status = null) => Ok(_containment.List(status));

    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("{id}/approve")]
    [ProducesResponseType(typeof(ContainmentProposalDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public Task<IActionResult> Approve(string id, [FromBody] ContainmentDecisionRequest? request, CancellationToken cancellationToken)
        => Decide(() => _containment.ApproveAsync(id, Actor, request?.Justification ?? string.Empty, cancellationToken));

    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("{id}/reject")]
    [ProducesResponseType(typeof(ContainmentProposalDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public Task<IActionResult> Reject(string id, [FromBody] ContainmentDecisionRequest? request, CancellationToken cancellationToken)
        => Decide(() => _containment.RejectAsync(id, Actor, request?.Justification ?? string.Empty, cancellationToken));

    private string Actor => HttpContext?.User?.Identity?.Name ?? string.Empty;

    private async Task<IActionResult> Decide(Func<Task<ContainmentProposalDto>> decide)
    {
        try
        {
            return Ok(await decide());
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Title = "Proposal not found", Detail = ex.Message, Status = StatusCodes.Status404NotFound });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Proposal already decided", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid decision", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }
}

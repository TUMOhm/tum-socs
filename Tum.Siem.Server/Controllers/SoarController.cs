// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// SOAR playbooks (alerts:manage to define), runs (alerts:read to view) and approvals (incidents:write + justification).
/// </summary>
[ApiController]
[Route("api/soar")]
[Produces("application/json")]
public sealed class SoarController : ControllerBase
{
    private readonly ISoarPlaybookService _soar;

    public SoarController(ISoarPlaybookService soar) => _soar = soar ?? throw new ArgumentNullException(nameof(soar));

    private string Actor => HttpContext?.User?.Identity?.Name ?? string.Empty;

    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet("playbooks")]
    [ProducesResponseType(typeof(IReadOnlyList<SoarPlaybookDto>), StatusCodes.Status200OK)]
    public IActionResult GetPlaybooks() => Ok(_soar.GetPlaybooks());

    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPut("playbooks/{id}")]
    [ProducesResponseType(typeof(SoarPlaybookDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult UpsertPlaybook(string id, [FromBody] SoarPlaybookDto playbook)
    {
        try
        {
            return Ok(_soar.UpsertPlaybook(playbook with { Id = id }, Actor));
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid playbook", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpDelete("playbooks/{id}")]
    public IActionResult DeletePlaybook(string id) => _soar.DeletePlaybook(id, Actor) ? NoContent() : NotFound();

    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet("runs")]
    [ProducesResponseType(typeof(IReadOnlyList<SoarRunDto>), StatusCodes.Status200OK)]
    public IActionResult GetRuns([FromQuery] string? status = null) => Ok(_soar.GetRuns(status));

    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("runs/{id}/approve")]
    public Task<IActionResult> Approve(string id, [FromBody] SoarDecisionRequest? request, CancellationToken cancellationToken)
        => Decide(() => _soar.ApproveAsync(id, Actor, request?.Justification ?? string.Empty, cancellationToken));

    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("runs/{id}/reject")]
    public Task<IActionResult> Reject(string id, [FromBody] SoarDecisionRequest? request, CancellationToken cancellationToken)
        => Decide(() => _soar.RejectAsync(id, Actor, request?.Justification ?? string.Empty, cancellationToken));

    /// <summary>
    /// The automation's report of a step it performed. No user token: the request is authenticated by its HMAC
    /// signature (Siem:SoarWebhookSigningKey) over "{X-Tum-Timestamp}.{body}", within a 5-minute window.
    /// </summary>
    [AllowAnonymous]
    [HttpPost("runs/{id}/callback")]
    [RequestSizeLimit(16 * 1024)]
    public async Task<IActionResult> Callback(
        string id,
        [FromHeader(Name = SoarHeaders.Timestamp)] string? timestamp = null,
        [FromHeader(Name = SoarHeaders.Signature)] string? signature = null,
        CancellationToken cancellationToken = default)
    {
        string body;
        using (var reader = new StreamReader(Request.Body, Encoding.UTF8))
        {
            body = await reader.ReadToEndAsync(cancellationToken);
        }

        try
        {
            var run = await _soar.RecordCallbackAsync(id, timestamp, signature, body, cancellationToken);
            return Ok(new { runId = run.Id, status = run.Status });   // the run itself stays behind the analyst API
        }
        catch (UnauthorizedAccessException ex)
        {
            return Unauthorized(new ProblemDetails { Title = "Callback not authenticated", Detail = ex.Message, Status = StatusCodes.Status401Unauthorized });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Title = "Unknown run or delivery", Detail = ex.Message, Status = StatusCodes.Status404NotFound });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Delivery already reported", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid callback", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    private async Task<IActionResult> Decide(Func<Task<SoarRunDto>> decide)
    {
        try
        {
            return Ok(await decide());
        }
        catch (UnauthorizedAccessException ex)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails { Title = "Cross-tenant decision forbidden", Detail = ex.Message, Status = StatusCodes.Status403Forbidden });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Title = "Run not found", Detail = ex.Message, Status = StatusCodes.Status404NotFound });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Run not awaiting approval", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid decision", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }
}

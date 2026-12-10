// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Audit;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Authorization;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Admin-only API for WORM cold archiving, isolated DR restore-and-verify drills,
/// and archive-guarded retention pruning. Fails closed on unconfigured targets, invalid identifiers,
/// path traversal attempts, and RBAC violations.
/// </summary>
[Authorize]
[ApiController]
[Route("api/worm/archive")]
[Produces("application/json")]
public sealed class WormArchiveController : ControllerBase
{
    private readonly IWormArchiveService _archiveService;

    public WormArchiveController(IWormArchiveService archiveService)
        => _archiveService = archiveService ?? throw new ArgumentNullException(nameof(archiveService));

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpGet("status")]
    [ProducesResponseType(typeof(WormArchiveStatusResult), StatusCodes.Status200OK)]
    public async Task<ActionResult<WormArchiveStatusResult>> GetStatus(CancellationToken cancellationToken)
        => Ok(await _archiveService.GetStatusAsync(cancellationToken));

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpGet("list")]
    [ProducesResponseType(typeof(IReadOnlyList<WormArchiveSummaryDto>), StatusCodes.Status200OK)]
    public async Task<ActionResult<IReadOnlyList<WormArchiveSummaryDto>>> ListArchives(CancellationToken cancellationToken)
        => Ok(await _archiveService.ListArchivesAsync(cancellationToken));

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpPost("run")]
    [ProducesResponseType(typeof(WormArchiveRunResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(WormArchiveRunResult), StatusCodes.Status422UnprocessableEntity)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> TriggerArchive(
        [FromBody] TriggerWormArchiveRequest? request,
        CancellationToken cancellationToken)
    {
        try
        {
            string actor = User?.Identity?.Name ?? "admin";
            var result = await _archiveService.ArchiveNowAsync(request, actor, cancellationToken);
            return result.Succeeded
                ? Ok(result)
                : UnprocessableEntity(result);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid WORM Archive Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (InvalidOperationException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "WORM Archive Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpPost("dr-drill")]
    [ProducesResponseType(typeof(WormDrDrillReport), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> RunDrDrill(
        [FromBody] RunWormDrDrillRequest? request,
        CancellationToken cancellationToken)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.ArchiveId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid DR Drill Request",
                Detail = "ArchiveId is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            string actor = User?.Identity?.Name ?? "admin";
            var report = await _archiveService.RunDrDrillAsync(request, actor, cancellationToken);
            return Ok(report);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid DR Drill Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (DirectoryNotFoundException ex)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Archive Not Found",
                Detail = ex.Message,
                Status = StatusCodes.Status404NotFound
            });
        }
        catch (InvalidOperationException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "DR Drill Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    [Authorize(Policy = SiemPermissions.InfraOperate)]
    [HttpPost("retention/purge")]
    [ProducesResponseType(typeof(WormRetentionPurgeResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(WormRetentionPurgeResult), StatusCodes.Status409Conflict)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> PurgeExpiredSegments(
        [FromBody] RunWormRetentionPurgeRequest? request,
        CancellationToken cancellationToken)
    {
        try
        {
            string actor = User?.Identity?.Name ?? "admin";
            var result = await _archiveService.PurgeExpiredSegmentsAsync(request, actor, cancellationToken);
            return result.Succeeded
                ? Ok(result)
                : Conflict(result);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Retention Purge Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }
}

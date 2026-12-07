// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Server.Extensions;

namespace Tum.Siem.Server.Controllers;

/// <summary>BYOM AI accuracy evaluation and drift gate (ai:configure: it calls the provider once per case).</summary>
[ApiController]
[Route("api/ai/evals")]
[Produces("application/json")]
public sealed class AiEvalController : ControllerBase
{
    private readonly IAiEvalService _evals;

    public AiEvalController(IAiEvalService evals) => _evals = evals ?? throw new ArgumentNullException(nameof(evals));

    private string Actor => HttpContext?.User?.Identity?.Name ?? string.Empty;

    [Authorize(Policy = SiemPermissions.AiConfigure)]
    [HttpPost("run")]
    [EnableRateLimiting(ServiceCollectionExtensions.AiRateLimitPolicyName)]
    [ProducesResponseType(typeof(AiEvalReportDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> Run(CancellationToken cancellationToken)
    {
        try
        {
            return Ok(await _evals.RunAsync(Actor, cancellationToken));
        }
        catch (AiProviderUnconfiguredException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails { Title = "AI Provider Unconfigured", Detail = ex.Message, Status = StatusCodes.Status503ServiceUnavailable });
        }
    }

    [Authorize(Policy = SiemPermissions.AiAnalyze)]
    [HttpGet("last")]
    [ProducesResponseType(typeof(AiEvalReportDto), StatusCodes.Status200OK)]
    public IActionResult Last() => _evals.LastReport is { } report ? Ok(report) : NoContent();

    [Authorize(Policy = SiemPermissions.AiConfigure)]
    [HttpPost("baseline")]
    [ProducesResponseType(typeof(AiEvalReportDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public IActionResult PromoteBaseline()
    {
        try
        {
            return Ok(_evals.PromoteLastAsBaseline(Actor));
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "No baseline candidate", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
    }
}

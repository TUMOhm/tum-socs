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

/// <summary>Built-in hunt hypotheses: the run audit trail, and running one on demand.</summary>
[ApiController]
[Route("api/hunting/autonomous")]
[Produces("application/json")]
[Authorize(Policy = SiemPermissions.HuntingRun)]
public sealed class AutonomousHuntController : ControllerBase
{
    private readonly IAutonomousHuntService _hunts;

    public AutonomousHuntController(IAutonomousHuntService hunts)
        => _hunts = hunts ?? throw new ArgumentNullException(nameof(hunts));

    /// <summary>The templates that can be run.</summary>
    [HttpGet("templates")]
    [ProducesResponseType(typeof(IReadOnlyList<string>), StatusCodes.Status200OK)]
    public IActionResult Templates() => Ok(HuntTemplates.All);

    /// <summary>Recent runs, newest first, with their findings.</summary>
    [HttpGet("runs")]
    [ProducesResponseType(typeof(IReadOnlyList<HuntRunRecord>), StatusCodes.Status200OK)]
    public IActionResult Runs([FromQuery] int limit = 50) => Ok(_hunts.ListRuns(limit));

    /// <summary>Runs a template now over [fromUtc, toUtc] (default: the last 24 hours).</summary>
    [HttpPost("{template}/run")]
    [ProducesResponseType(typeof(HuntRunRecord), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Run(string template, [FromQuery] DateTimeOffset? fromUtc, [FromQuery] DateTimeOffset? toUtc, CancellationToken cancellationToken)
    {
        try
        {
            DateTimeOffset to = toUtc ?? DateTimeOffset.UtcNow;
            DateTimeOffset from = fromUtc ?? to.AddHours(-24);   // throws for dates near DateTimeOffset.MinValue: 400 below
            var run = await _hunts.RunAsync(template, from, to, "manual", HttpContext?.User?.Identity?.Name, cancellationToken);
            return Ok(run);
        }
        catch (ArgumentException ex)   // includes ArgumentOutOfRangeException from the default window
        {
            return BadRequest(new ProblemDetails { Title = "Invalid hunt request", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }
}

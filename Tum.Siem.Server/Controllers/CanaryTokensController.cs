// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Server.Controllers;

/// <summary>Deception engineering: mint, list and revoke canary tokens and decoy routes.</summary>
[ApiController]
[Route("api/canaries")]
public sealed class CanaryTokensController : ControllerBase
{
    private readonly ICanaryTokenService _canaries;

    public CanaryTokensController(ICanaryTokenService canaries)
    {
        _canaries = canaries ?? throw new ArgumentNullException(nameof(canaries));
    }

    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<CanaryTokenDto>), StatusCodes.Status200OK)]
    public IActionResult List() => Ok(_canaries.List());

    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPost]
    [ProducesResponseType(typeof(CanaryTokenDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public IActionResult Mint([FromBody] MintCanaryTokenRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid canary request", Status = StatusCodes.Status400BadRequest });
        }

        try
        {
            var token = _canaries.Mint(request, User?.Identity?.Name);
            return StatusCode(StatusCodes.Status201Created, token);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid canary request", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
        catch (InvalidOperationException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails { Title = "Canary store unavailable", Detail = ex.Message, Status = StatusCodes.Status503ServiceUnavailable });
        }
    }

    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpDelete("{id}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public IActionResult Revoke(string id)
    {
        try
        {
            return _canaries.Revoke(id) ? NoContent() : NotFound();
        }
        catch (InvalidOperationException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails { Title = "Canary store unavailable", Detail = ex.Message, Status = StatusCodes.Status503ServiceUnavailable });
        }
    }
}

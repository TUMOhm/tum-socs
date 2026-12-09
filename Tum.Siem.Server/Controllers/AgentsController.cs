// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

[Authorize]
[ApiController]
[Route("api/agents")]
[Produces("application/json")]
public sealed class AgentsController : ControllerBase
{
    public const string AgentTokenHeaderName = "X-Agent-Token";

    private readonly IAgentFleetService _agentFleet;
    private readonly SiemServerOptions _siemOptions;

    public AgentsController(IAgentFleetService agentFleet, IOptions<SiemServerOptions>? siemOptions = null)
    {
        _agentFleet = agentFleet ?? throw new ArgumentNullException(nameof(agentFleet));
        _siemOptions = siemOptions?.Value ?? new SiemServerOptions();
    }

    /// <summary>
    /// Lists all enrolled endpoint agents and real-time fleet health summary.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(AgentFleetSummaryResponse), StatusCodes.Status200OK)]
    public IActionResult GetFleet()
    {
        return Ok(_agentFleet.GetFleetSummary());
    }

    /// <summary>
    /// Enrolls a new endpoint agent and returns a one-time CSPRNG enrollment token.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("enroll")]
    [ProducesResponseType(typeof(EnrollAgentResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult EnrollAgent([FromBody] EnrollAgentRequest? request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.Hostname))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Agent Enrollment Request",
                Detail = "A non-empty 'hostname' field is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            if (!TryResolveHttpsOrigin(out string? baseUrl, out IActionResult? originError))
            {
                return originError!;
            }

            var enrolled = _agentFleet.EnrollAgent(request, baseUrl);
            return Created($"/api/agents/{enrolled.Agent.AgentId}", enrolled);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Agent Enrollment Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Receives an authenticated endpoint agent heartbeat and telemetry update via X-Agent-Token.
    /// </summary>
    [AllowAnonymous]
    [HttpPost("{agentId}/heartbeat")]
    [ProducesResponseType(typeof(AgentSummaryDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public IActionResult Heartbeat(
        string agentId,
        [FromBody] AgentHeartbeatRequest? request,
        [FromHeader(Name = AgentTokenHeaderName)] string? agentToken = null)
    {
        if (string.IsNullOrWhiteSpace(agentToken))
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Agent Authentication Required",
                Detail = $"Missing required '{AgentTokenHeaderName}' header.",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        try
        {
            var updated = _agentFleet.RecordHeartbeat(agentId, agentToken, request ?? new AgentHeartbeatRequest());
            if (updated == null)
            {
                return Unauthorized(new ProblemDetails
                {
                    Title = "Agent Authentication Failed",
                    Detail = "Invalid agent identifier or X-Agent-Token.",
                    Status = StatusCodes.Status401Unauthorized
                });
            }

            return Ok(updated);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Heartbeat Payload",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Revokes an endpoint agent's credentials and removes it from the fleet registry.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AgentsDelete)]
    [HttpDelete("{agentId}")]
    [ProducesResponseType(typeof(DeleteAgentResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult DeleteAgent(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Agent ID",
                Detail = "An agentId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (!_agentFleet.DeleteAgent(agentId))
        {
            return NotFound(new ProblemDetails
            {
                Title = "Agent Not Found",
                Detail = $"No enrolled agent found with ID '{agentId}'.",
                Status = StatusCodes.Status404NotFound
            });
        }

        return Ok(new DeleteAgentResponse
        {
            Deleted = true,
            AgentId = agentId.Trim()
        });
    }

    /// <summary>
    /// Redeems a single-use, short-lived bootstrap token and returns an unattended Linux Bash installer script.
    /// </summary>
    [AllowAnonymous]
    [HttpGet("install.sh")]
    [Produces("text/x-shellscript")]
    [ProducesResponseType(typeof(string), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public IActionResult GetLinuxInstallScript(
        [FromQuery] string? token = null,
        [FromHeader(Name = "X-Bootstrap-Token")] string? headerToken = null)
    {
        return RedeemInstallScriptInternal("linux", token ?? headerToken, "text/x-shellscript; charset=utf-8");
    }

    /// <summary>
    /// Redeems a single-use, short-lived bootstrap token and returns an unattended Windows PowerShell installer script.
    /// </summary>
    [AllowAnonymous]
    [HttpGet("install.ps1")]
    [Produces("text/plain")]
    [ProducesResponseType(typeof(string), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public IActionResult GetWindowsInstallScript(
        [FromQuery] string? token = null,
        [FromHeader(Name = "X-Bootstrap-Token")] string? headerToken = null)
    {
        return RedeemInstallScriptInternal("windows", token ?? headerToken, "text/plain; charset=utf-8");
    }

    private IActionResult RedeemInstallScriptInternal(string osPlatform, string? token, string contentType)
    {
        if (Response?.Headers != null)
        {
            Response.Headers.CacheControl = "no-store, no-cache, max-age=0";
            Response.Headers.Pragma = "no-cache";
        }

        if (!string.IsNullOrWhiteSpace(_siemOptions.PublicBaseUrl) &&
            (!Uri.TryCreate(_siemOptions.PublicBaseUrl.Trim(), UriKind.Absolute, out Uri? publicUri) ||
             publicUri.Scheme != Uri.UriSchemeHttps))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid PublicBaseUrl Configuration",
                Detail = "Siem:PublicBaseUrl must be a valid https:// origin for agent onboarding.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        bool isHttps = Request == null || string.Equals(Request.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool isLoopbackConn = HttpContext?.Connection?.LocalIpAddress == null ||
                              System.Net.IPAddress.IsLoopback(HttpContext.Connection.LocalIpAddress);
        if (!isHttps && string.IsNullOrWhiteSpace(_siemOptions.PublicBaseUrl) && !isLoopbackConn)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "HTTPS Origin Required",
                Detail = "Agent onboarding over non-loopback HTTP requires TLS or Siem:PublicBaseUrl configured with an https:// origin.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        string? script = _agentFleet.RedeemInstallScript(token, osPlatform);
        if (script == null)
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Invalid or Expired Bootstrap Token",
                Detail = "The onboarding bootstrap token is missing, expired, or has already been redeemed.",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        return Content(script, contentType);
    }

    private bool TryResolveHttpsOrigin(out string? baseUrl, out IActionResult? errorResult)
    {
        if (Request?.Host.HasValue == true &&
            string.Equals(Request.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            baseUrl = $"{Request.Scheme}://{Request.Host}";
            errorResult = null;
            return true;
        }

        if (!string.IsNullOrWhiteSpace(_siemOptions.PublicBaseUrl))
        {
            if (!Uri.TryCreate(_siemOptions.PublicBaseUrl.Trim(), UriKind.Absolute, out Uri? publicUri) ||
                publicUri.Scheme != Uri.UriSchemeHttps)
            {
                baseUrl = null;
                errorResult = BadRequest(new ProblemDetails
                {
                    Title = "Invalid PublicBaseUrl Configuration",
                    Detail = "Siem:PublicBaseUrl must be a valid https:// origin for agent onboarding.",
                    Status = StatusCodes.Status400BadRequest
                });
                return false;
            }

            baseUrl = publicUri.GetLeftPart(UriPartial.Authority);
            errorResult = null;
            return true;
        }

        if (Request?.Host.HasValue == true && !IsLoopbackHost(Request.Host.Host))
        {
            baseUrl = null;
            errorResult = BadRequest(new ProblemDetails
            {
                Title = "HTTPS Origin Required",
                Detail = "Agent onboarding over non-loopback HTTP requires TLS or Siem:PublicBaseUrl configured with an https:// origin.",
                Status = StatusCodes.Status400BadRequest
            });
            return false;
        }

        baseUrl = null;
        errorResult = null;
        return true;
    }

    private static bool IsLoopbackHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return System.Net.IPAddress.TryParse(host, out var ip) && System.Net.IPAddress.IsLoopback(ip);
    }
}

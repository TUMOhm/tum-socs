// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Server.Middleware;
using Tum.Siem.Server.Extensions;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Model-agnostic Bring-Your-Own-Model (BYOM) AI Threat Analyzer endpoints.
/// </summary>
[Authorize]
[ApiController]
[Route("api/ai")]
[Produces("application/json")]
public sealed class AiController : ControllerBase
{
    private readonly IAiThreatAnalyzerService _aiService;
    private readonly IContainmentApprovalService? _containment;

    public AiController(IAiThreatAnalyzerService aiService, IContainmentApprovalService? containment = null)
    {
        _aiService = aiService ?? throw new ArgumentNullException(nameof(aiService));
        _containment = containment;
    }

    /// <summary>
    /// Gets the current BYOM AI provider configuration (with API keys masked).
    /// </summary>
    [Authorize(Policy = SiemPermissions.AiAnalyze)]
    [HttpGet("config")]
    [ProducesResponseType(typeof(AiProviderConfigResponse), StatusCodes.Status200OK)]
    public IActionResult GetConfig()
    {
        return Ok(_aiService.GetConfig());
    }

    /// <summary>
    /// Validates and persists BYOM AI provider configuration.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AiConfigure)]
    [HttpPut("config")]
    [ProducesResponseType(typeof(AiProviderConfigResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> UpdateConfig(
        [FromBody] UpdateAiProviderConfigRequest? request,
        CancellationToken cancellationToken)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid AI Configuration",
                Detail = "Configuration request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            var updated = await _aiService.UpdateConfigAsync(request, actor: Actor, cancellationToken: cancellationToken);
            return Ok(updated);
        }
        catch (AiProviderValidationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid AI Configuration",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Tests live connectivity to the submitted or currently saved AI provider.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AiConfigure)]
    [HttpPost("test")]
    [EnableRateLimiting(ServiceCollectionExtensions.AiRateLimitPolicyName)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status502BadGateway)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    [ProducesResponseType(typeof(AiConnectionTestResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> TestConnection(
        [FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] UpdateAiProviderConfigRequest? request,
        CancellationToken cancellationToken)
    {
        try
        {
            var result = await _aiService.TestConnectionAsync(request, cancellationToken);
            SetAuditDetail(
                $"AI connectivity test: provider={result.Provider} model={result.Model} local={result.IsLocalEndpoint} success={result.Success}");
            return Ok(result);
        }
        catch (AiProviderUnconfiguredException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "AI Provider Unconfigured",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (AiProviderValidationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid AI Configuration",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (AiProviderUpstreamException ex) when (ex.IsLimit)
        {
            // Limits keep their status (503 busy / 502 oversized); ordinary failed probes stay HTTP 200 with Success=false.
            return StatusCode(ex.StatusCode, new ProblemDetails
            {
                Title = ex.StatusCode == StatusCodes.Status503ServiceUnavailable ? "AI Provider Busy" : "AI Provider Response Too Large",
                Detail = ex.Message,
                Status = ex.StatusCode
            });
        }
    }

    /// <summary>
    /// Runs AI-assisted threat triage on a single event or recent batch of sanitized telemetry events.
    /// Fails closed with HTTP 503 if no AI provider is enabled/configured.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AiAnalyze)]
    [HttpPost("analyze")]
    [EnableRateLimiting(ServiceCollectionExtensions.AiRateLimitPolicyName)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [ProducesResponseType(typeof(AiThreatAnalysisResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status502BadGateway)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> Analyze(
        [FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] AnalyzeAttackRequest? request,
        CancellationToken cancellationToken)
    {
        request ??= new AnalyzeAttackRequest();

        try
        {
            var response = await _aiService.AnalyzeAsync(request, actor: Actor, cancellationToken: cancellationToken);
            if (_containment != null)
            {
                // Recommended containment becomes pending proposals awaiting an analyst; nothing is executed here.
                response = await _containment.RegisterAsync(response, Actor, cancellationToken);
            }

            SetAuditDetail(
                $"AI analysis: provider={response.Provider} model={response.Model} local={response.IsLocalEndpoint} " +
                $"events={response.EventsAnalyzedCount} piiSanitized={response.PiiSanitizedBeforeSend} promptSha256={response.PromptSha256}");
            return Ok(response);
        }
        catch (AiProviderUnconfiguredException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "AI Provider Unconfigured",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (AiProviderValidationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Analysis Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (AiEventNotFoundException ex)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Telemetry Event Not Found",
                Detail = ex.Message,
                Status = StatusCodes.Status404NotFound
            });
        }
        catch (AiProviderUpstreamException ex)
        {
            int statusCode = ex.StatusCode is StatusCodes.Status502BadGateway or StatusCodes.Status503ServiceUnavailable
                ? ex.StatusCode
                : StatusCodes.Status502BadGateway;

            return StatusCode(statusCode, new ProblemDetails
            {
                Title = statusCode == StatusCodes.Status503ServiceUnavailable
                    ? "AI Provider Unavailable"
                    : "AI Provider Upstream Error",
                Detail = ex.Message,
                Status = statusCode
            });
        }
    }

    /// <summary>The authenticated operator (null outside an HTTP request, e.g. in unit tests).</summary>
    private string? Actor => HttpContext?.User?.Identity?.Name;

    /// <summary>Hands a secret-free description of this call to the web audit (WORM) record.</summary>
    private void SetAuditDetail(string detail)
    {
        if (HttpContext != null)
        {
            HttpContext.Items[WebAuditMiddleware.AuditDetailKey] = detail;
        }
    }
}

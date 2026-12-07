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
using Tum.Trust.Security.Infrastructure.Query;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Wave B Wazuh-parity controller serving Threat Hunting analytics,
/// MITRE ATT&amp;CK 15-tactic Matrix coverage, and Malware/Process Anomaly detection.
/// </summary>
[Authorize]
[ApiController]
[Produces("application/json")]
public sealed class ThreatHuntingController : ControllerBase
{
    private readonly IThreatHuntingService _service;
    private readonly IAiThreatAnalyzerService? _ai;
    private readonly IEvidenceCitationVerifier? _citations;
    private readonly TimeProvider _time;

    public ThreatHuntingController(
        IThreatHuntingService service,
        IAiThreatAnalyzerService? ai = null,
        IEvidenceCitationVerifier? citations = null,
        TimeProvider? time = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _ai = ai;
        _citations = citations;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>
    /// Turns an analyst's question into a validated event query (DSL, window, limit). The model's answer is checked by
    /// <see cref="PromptQueryValidator"/>: SQL, bare wildcards, more than 20 terms, windows over 24 hours or limits over
    /// 500 are refused with 400. Nothing is run here.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AiAnalyze)]
    [HttpPost("/api/threat-hunting/prompt-query")]
    [EnableRateLimiting(ServiceCollectionExtensions.AiRateLimitPolicyName)]
    [ProducesResponseType(typeof(PromptQueryTranslation), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status502BadGateway)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> TranslatePromptQuery([FromBody] PromptQueryRequest request, CancellationToken cancellationToken)
    {
        if (_ai == null)
        {
            return Problem(StatusCodes.Status503ServiceUnavailable, "AI Provider Unavailable", "No AI analyzer is registered.");
        }

        DateTimeOffset now = _time.GetUtcNow();
        string raw;
        try
        {
            raw = await _ai.ProposeHuntQueryAsync(request?.Question ?? string.Empty, now, cancellationToken).ConfigureAwait(false);
        }
        catch (AiProviderUnconfiguredException ex)
        {
            return Problem(StatusCodes.Status503ServiceUnavailable, "AI Provider Unconfigured", ex.Message);
        }
        catch (AiProviderValidationException ex)
        {
            return Problem(StatusCodes.Status400BadRequest, "Invalid Question", ex.Message);
        }
        catch (AiProviderUpstreamException ex)
        {
            int status = ex.StatusCode == StatusCodes.Status503ServiceUnavailable ? ex.StatusCode : StatusCodes.Status502BadGateway;
            return Problem(status, "AI Provider Error", ex.Message);
        }

        if (!PromptQueryValidator.TryValidate(raw, now, out var query, out string error))
        {
            return Problem(StatusCodes.Status400BadRequest, "Rejected Query Proposal", error);
        }

        return Ok(new PromptQueryTranslation
        {
            DslQuery = query!.Query,
            FromUtc = query.FromUtc!.Value,
            ToUtc = query.ToUtc!.Value,
            Category = query.Category?.ToString(),
            Limit = query.Limit
        });
    }

    /// <summary>
    /// Checks cited events against the log store: each must exist with the cited tamper_proof_hash (and timestamp,
    /// within a second). Unverified citations are returned separately; an unreachable store verifies nothing.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpPost("/api/threat-hunting/verify-citations")]
    [ProducesResponseType(typeof(EvidenceCitationVerification), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> VerifyCitations([FromBody] IReadOnlyList<EvidenceCitation>? citations, CancellationToken cancellationToken)
    {
        if (citations == null || citations.Count == 0)
        {
            return Problem(StatusCodes.Status400BadRequest, "No Citations", "Send at least one citation.");
        }

        if (_citations == null)
        {
            return Problem(StatusCodes.Status503ServiceUnavailable, "Log Store Unavailable", "No citation verifier is registered.");
        }

        return Ok(await _citations.VerifyAsync(citations, cancellationToken).ConfigureAwait(false));
    }

    private ObjectResult Problem(int status, string title, string detail)
        => StatusCode(status, new ProblemDetails { Title = title, Detail = detail, Status = status });

    [Authorize(Policy = SiemPermissions.RadarRead)]
    [HttpGet("/api/threat-hunting/summary")]
    [ProducesResponseType(typeof(ThreatHuntingSummaryResponse), StatusCodes.Status200OK)]
    public async Task<ActionResult<ThreatHuntingSummaryResponse>> GetThreatHuntingSummary(
        [FromQuery] string? q = null,
        [FromQuery] string? severity = null,
        [FromQuery] string? technique = null,
        [FromQuery] string? agent = null,
        [FromQuery] int limit = 100,
        CancellationToken cancellationToken = default)
    {
        return Ok(await _service.GetThreatHuntingSummaryAsync(q, severity, technique, agent, limit, cancellationToken)
            .ConfigureAwait(false));
    }

    [Authorize(Policy = SiemPermissions.RulesRead)]
    [HttpGet("/api/mitre/matrix")]
    [ProducesResponseType(typeof(MitreMatrixResponse), StatusCodes.Status200OK)]
    public async Task<ActionResult<MitreMatrixResponse>> GetMitreMatrix([FromQuery] int? hours = null, CancellationToken cancellationToken = default)
    {
        return Ok(await _service.GetMitreMatrixAsync(hours, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Drill-down: the recent events behind a technique's live hits.</summary>
    [Authorize(Policy = SiemPermissions.RulesRead)]
    [HttpGet("/api/mitre/techniques/{techniqueId}/hits")]
    [ProducesResponseType(typeof(IReadOnlyList<MitreTechniqueHitDto>), StatusCodes.Status200OK)]
    public async Task<ActionResult<IReadOnlyList<MitreTechniqueHitDto>>> GetMitreTechniqueHits(
        string techniqueId, [FromQuery] int? hours = null, [FromQuery] int limit = 50, CancellationToken cancellationToken = default)
    {
        return Ok(await _service.GetMitreTechniqueHitsAsync(techniqueId, hours, limit, cancellationToken).ConfigureAwait(false));
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/malware/summary")]
    [ProducesResponseType(typeof(MalwareDetectionSummaryResponse), StatusCodes.Status200OK)]
    public async Task<ActionResult<MalwareDetectionSummaryResponse>> GetMalwareSummary(
        [FromQuery] int limit = 100,
        CancellationToken cancellationToken = default)
    {
        return Ok(await _service.GetMalwareSummaryAsync(limit, cancellationToken).ConfigureAwait(false));
    }
}

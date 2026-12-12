// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Server.Middleware;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Single-node Decoder Studio API: analyze a pasted sample, preview a draft decoder pack against the Sigma logsource
/// index, and manage locally stored user packs and built-in overrides.
/// </summary>
/// <remarks>
/// Every endpoint requires <see cref="SiemPermissions.SettingsManage"/> and the platform tenant, because decoder packs
/// are shared by every tenant on the node. Every mutation is written to the WORM ledger and fails closed. The pasted
/// sample is processed in memory only: it is never persisted, audited, or logged. There is no fleet push, drift
/// control, approval flow, or per-tenant distribution.
/// </remarks>
[Authorize(Policy = SiemPermissions.SettingsManage)]
[ApiController]
[Route("api/decoders/studio")]
[Produces("application/json")]
public sealed class DecoderStudioController : ControllerBase
{
    /// <summary>
    /// Maximum request body for every studio endpoint: a 64 KB pack and a 32K-character sample, each at worst-case
    /// JSON escaping, plus envelope overhead.
    /// </summary>
    public const long MaxStudioRequestBytes = 512 * 1024;

    private readonly IDecoderStudioService _studio;
    private readonly ITenantContext? _tenantContext;

    public DecoderStudioController(IDecoderStudioService studio, ITenantContext? tenantContext = null)
    {
        _studio = studio ?? throw new ArgumentNullException(nameof(studio));
        _tenantContext = tenantContext;
    }

    private ObjectResult? PlatformOnly()
        => (_tenantContext?.TenantId ?? TenantIds.Default) == TenantIds.Default
            ? null
            : StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Platform Administrator Required",
                Detail = "Decoder packs are shared across tenants on this node and can only be managed by platform administrators.",
                Status = StatusCodes.Status403Forbidden
            });

    /// <summary>Tries each parse primitive against one pasted sample line. The sample is never persisted.</summary>
    [HttpPost("analyze")]
    [RequestSizeLimit(MaxStudioRequestBytes)]
    [ProducesResponseType(typeof(DecoderStudioAnalyzeResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult Analyze([FromBody] DecoderStudioAnalyzeRequest? request)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (request is null)
        {
            return Invalid("A JSON body with a 'sample' field is required.");
        }

        try
        {
            return Ok(_studio.Analyze(request));
        }
        catch (ArgumentException ex)
        {
            return Invalid(ex.Message);
        }
    }

    /// <summary>Validates a draft pack and previews its normalized event, Sigma bucket summary, and missing-field hints.</summary>
    [HttpPost("preview")]
    [RequestSizeLimit(MaxStudioRequestBytes)]
    [ProducesResponseType(typeof(DecoderStudioPreviewResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult Preview([FromBody] DecoderStudioPreviewRequest? request)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (request is null)
        {
            return Invalid("A JSON body with a draft pack and a 'sample' field is required.");
        }

        try
        {
            return Ok(_studio.Preview(request));
        }
        catch (ArgumentException ex)
        {
            return Invalid(ex.Message);
        }
    }

    /// <summary>Lists built-in packs (with override state) and locally stored user packs.</summary>
    [HttpGet("packs")]
    [ProducesResponseType(typeof(DecoderStudioInventory), StatusCodes.Status200OK)]
    public IActionResult List()
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        return Ok(_studio.List());
    }

    /// <summary>Returns a pack as a structured draft and YAML (use <c>origin=builtin</c> for the pre-override built-in text).</summary>
    [HttpGet("packs/{id}")]
    [ProducesResponseType(typeof(DecoderStudioPackDetail), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult Get(string id, [FromQuery] string? origin = null)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (!IsAcceptableId(id))
        {
            return Invalid("The pack id is not valid.");
        }

        try
        {
            return Ok(_studio.Get(id, IsBuiltInOrigin(origin)));
        }
        catch (KeyNotFoundException ex)
        {
            return NotFoundProblem(ex.Message);
        }
        catch (DecoderStudioRecoveryRequiredException)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Recovery Required",
                Detail = "A decoder pack change could not be audited and its rollback failed. Studio changes are blocked until an operator restores the pack directory and restarts the service.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    /// <summary>Exports a pack as a YAML file.</summary>
    [HttpGet("packs/{id}/export")]
    [ProducesResponseType(typeof(FileContentResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult Export(string id, [FromQuery] string? origin = null)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (!IsAcceptableId(id))
        {
            return Invalid("The pack id is not valid.");
        }

        try
        {
            string yaml = _studio.ExportYaml(id, IsBuiltInOrigin(origin));
            return File(Encoding.UTF8.GetBytes(yaml), "application/x-yaml; charset=utf-8", id.Trim() + ".yml");
        }
        catch (KeyNotFoundException ex)
        {
            return NotFoundProblem(ex.Message);
        }
        catch (DecoderStudioRecoveryRequiredException)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Recovery Required",
                Detail = "A decoder pack change could not be audited and its rollback failed. Studio changes are blocked until an operator restores the pack directory and restarts the service.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    /// <summary>Creates a user pack, or a local override of a built-in pack when <c>overrideBuiltIn</c> is set.</summary>
    [HttpPost("packs")]
    [RequestSizeLimit(MaxStudioRequestBytes)]
    [ProducesResponseType(typeof(DecoderStudioMutationResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(DecoderStudioMutationResult), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public Task<IActionResult> Create([FromBody] DecoderStudioSaveRequest? request, CancellationToken cancellationToken)
        => MutateAsync(request, (r, actor, ct) => _studio.CreateAsync(r, actor, ct), cancellationToken);

    /// <summary>Replaces the stored user pack with the given id.</summary>
    [HttpPut("packs/{id}")]
    [RequestSizeLimit(MaxStudioRequestBytes)]
    [ProducesResponseType(typeof(DecoderStudioMutationResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(DecoderStudioMutationResult), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public Task<IActionResult> Replace(string id, [FromBody] DecoderStudioSaveRequest? request, CancellationToken cancellationToken)
        => IsAcceptableId(id)
            ? MutateAsync(request, (r, actor, ct) => _studio.ReplaceAsync(id, r, actor, ct), cancellationToken)
            : Task.FromResult<IActionResult>(Invalid("The pack id is not valid."));

    /// <summary>Copies a built-in pack verbatim into the local user store as an override. The built-in file is not modified.</summary>
    [HttpPost("packs/{id}/override")]
    [ProducesResponseType(typeof(DecoderStudioMutationResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> OverrideBuiltIn(string id, CancellationToken cancellationToken)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (!IsAcceptableId(id))
        {
            return Invalid("The pack id is not valid.");
        }

        return await RunMutationAsync(() => _studio.OverrideBuiltInAsync(id, ResolveActor(), cancellationToken)).ConfigureAwait(false);
    }

    /// <summary>Imports a pack from YAML/JSON text.</summary>
    [HttpPost("import")]
    [RequestSizeLimit(MaxStudioRequestBytes)]
    [ProducesResponseType(typeof(DecoderStudioMutationResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(DecoderStudioMutationResult), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public Task<IActionResult> Import([FromBody] DecoderStudioSaveRequest? request, CancellationToken cancellationToken)
        => MutateAsync(request, (r, actor, ct) => _studio.ImportAsync(r, actor, ct), cancellationToken);

    /// <summary>Deletes a user pack or override. Deleting an override restores the built-in pack. Built-in packs cannot be deleted.</summary>
    [HttpDelete("packs/{id}")]
    [ProducesResponseType(typeof(DecoderStudioMutationResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> Delete(string id, CancellationToken cancellationToken)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (!IsAcceptableId(id))
        {
            return Invalid("The pack id is not valid.");
        }

        return await RunMutationAsync(() => _studio.DeleteAsync(id, ResolveActor(), cancellationToken)).ConfigureAwait(false);
    }

    private async Task<IActionResult> MutateAsync(
        DecoderStudioSaveRequest? request,
        Func<DecoderStudioSaveRequest, string, CancellationToken, Task<DecoderStudioMutationResult>> action,
        CancellationToken cancellationToken)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (request is null)
        {
            return Invalid("A JSON body with 'packText' or 'draft' is required.");
        }

        return await RunMutationAsync(() => action(request, ResolveActor(), cancellationToken)).ConfigureAwait(false);
    }

    private async Task<IActionResult> RunMutationAsync(Func<Task<DecoderStudioMutationResult>> run)
    {
        try
        {
            DecoderStudioMutationResult result = await run().ConfigureAwait(false);
            if (!result.Succeeded)
            {
                return BadRequest(result);
            }

            if (HttpContext != null)
            {
                HttpContext.Items[WebAuditMiddleware.AuditDetailKey] = result.AuditSummary;
            }

            return Ok(result);
        }
        catch (ArgumentException ex)
        {
            return Invalid(ex.Message);
        }
        catch (KeyNotFoundException ex)
        {
            return NotFoundProblem(ex.Message);
        }
        catch (DecoderStudioConflictException ex)
        {
            return StatusCode(StatusCodes.Status409Conflict, new ProblemDetails
            {
                Title = "Decoder Pack Conflict",
                Detail = ex.Message,
                Status = StatusCodes.Status409Conflict
            });
        }
        catch (DecoderStudioRecoveryRequiredException)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Recovery Required",
                Detail = "A decoder pack change could not be audited and its rollback failed. Studio changes are blocked until an operator restores the pack directory and restarts the service.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (DecoderStudioStoredNotActiveException)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Stored But Not Active",
                Detail = "The decoder pack change was stored and audited, but it did not become active. Review the pack inventory errors and reload; do not repeat the request.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (IOException)
        {
            // The message can name host paths; clients only learn that the audited change was not applied.
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Persistence or Audit Storage Unavailable",
                Detail = "The decoder pack change could not be stored or audited. Operation failed closed and nothing was changed.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    private static bool IsBuiltInOrigin(string? origin) => string.Equals(origin?.Trim(), "builtin", StringComparison.OrdinalIgnoreCase);

    private static bool IsAcceptableId(string? id) => !string.IsNullOrWhiteSpace(id) && id.Trim().Length <= 64;

    private ObjectResult Invalid(string detail) => BadRequest(new ProblemDetails
    {
        Title = "Invalid Decoder Studio Request",
        Detail = detail,
        Status = StatusCodes.Status400BadRequest
    });

    private ObjectResult NotFoundProblem(string detail) => NotFound(new ProblemDetails
    {
        Title = "Decoder Pack Not Found",
        Detail = detail,
        Status = StatusCodes.Status404NotFound
    });

    private string ResolveActor()
    {
        return User?.Identity?.Name
            ?? User?.FindFirst("preferred_username")?.Value
            ?? User?.FindFirst(ClaimTypes.Name)?.Value
            ?? User?.FindFirst("sub")?.Value
            ?? "admin";
    }
}

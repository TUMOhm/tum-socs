// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Server.Middleware;
using Tum.Siem.Server.Serialization;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Platform-administrator-only runtime Sigma engine logsource routing configuration API
/// (1-hop logsource alias map, extra global-bucket products, and validated JSON export/import).
/// </summary>
[Authorize(Roles = "Admin")]
[ApiController]
[Route("api/sigma/engine/config")]
[Produces("application/json")]
public sealed class SigmaEngineConfigController : ControllerBase
{
    // Finite request body limit derived from the maximum serialized indented export size at the absolute hard caps
    // (6 bytes per UTF-16 code unit for worst-case \uXXXX JSON escaping, plus indentation/punctuation/envelope overhead).
    private const long MaxEscapedTokenBytes = SigmaEngineOptions.AbsoluteMaxLogsourceValueLength * 6L;
    internal const long MaxConfigPayloadBytes =
        (SigmaEngineOptions.AbsoluteMaxLogsourceAliases * ((MaxEscapedTokenBytes * 2L) + 16L)) +
        (SigmaEngineOptions.AbsoluteMaxGlobalBucketProducts * (MaxEscapedTokenBytes + 16L)) +
        4096L;
    private const long MaxDryRunPayloadBytes = MaxConfigPayloadBytes + (64L * 1024L);
    private const string ExportFileName = "sigma-engine-config.json";

    private static readonly JsonSerializerOptions ExportJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly ISigmaEngineConfigService _configService;
    private readonly ITenantContext? _tenantContext;

    public SigmaEngineConfigController(
        ISigmaEngineConfigService configService,
        ITenantContext? tenantContext = null)
    {
        _configService = configService ?? throw new ArgumentNullException(nameof(configService));
        _tenantContext = tenantContext;
    }

    private bool IsPlatformTenant => (_tenantContext?.TenantId ?? TenantIds.Default) == TenantIds.Default;

    private ObjectResult? PlatformOnly()
        => IsPlatformTenant
            ? null
            : StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Platform Administrator Required",
                Detail = "Sigma engine logsource routing configuration is shared across tenants and can only be managed by platform administrators.",
                Status = StatusCodes.Status403Forbidden
            });

    /// <summary>
    /// Gets the active runtime Sigma logsource alias map, extra global-bucket products, and boot-time hard caps.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(SigmaEngineConfigResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public IActionResult GetConfig()
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        try
        {
            return Ok(_configService.GetConfig());
        }
        catch (ControlPlanePersistenceException)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Control-Plane Persistence Unavailable",
                Detail = "PostgreSQL control-plane persistence is unavailable. Operation failed closed.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (IOException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Persistence Storage Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    /// <summary>
    /// Validates, persists, audits to WORM, and atomically applies runtime Sigma logsource routing settings.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsManage)]
    [HttpPut]
    [RequestSizeLimit(MaxConfigPayloadBytes)]
    [ProducesResponseType(typeof(SigmaEngineConfigResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> UpdateConfig(
        [FromBody] UpdateSigmaEngineConfigRequest? request,
        CancellationToken cancellationToken)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Sigma Engine Config Payload",
                Detail = "A JSON configuration update payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            var result = await _configService.UpdateConfigAsync(request, ResolveActor(), cancellationToken).ConfigureAwait(false);
            if (HttpContext != null)
            {
                HttpContext.Items[WebAuditMiddleware.AuditDetailKey] = result.AuditSummary;
            }

            return Ok(result.Config);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Sigma Engine Configuration",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (ControlPlanePersistenceException)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Control-Plane Persistence Unavailable",
                Detail = "PostgreSQL control-plane persistence is unavailable. Operation failed closed.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (IOException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Persistence or Audit Storage Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (NotSupportedException ex)
        {
            return StatusCode(StatusCodes.Status501NotImplemented, new ProblemDetails
            {
                Title = "Runtime Routing Updates Not Supported",
                Detail = ex.Message,
                Status = StatusCodes.Status501NotImplemented
            });
        }
    }

    /// <summary>
    /// Exports the active runtime Sigma logsource routing configuration as a portable JSON file.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsRead)]
    [HttpGet("export")]
    [ProducesResponseType(typeof(SigmaEngineConfigExportDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public IActionResult ExportConfig()
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        try
        {
            var export = _configService.ExportConfig();
            string json = ServerAotJson.Serialize(export, ExportJsonOptions);
            return File(Encoding.UTF8.GetBytes(json), "application/json; charset=utf-8", ExportFileName);
        }
        catch (ControlPlanePersistenceException)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Control-Plane Persistence Unavailable",
                Detail = "PostgreSQL control-plane persistence is unavailable. Operation failed closed.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (IOException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Persistence Storage Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    /// <summary>
    /// Validates and applies an imported JSON Sigma logsource routing configuration all-or-nothing,
    /// persists it, and writes a WORM audit entry.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsManage)]
    [HttpPost("import")]
    [RequestSizeLimit(MaxConfigPayloadBytes)]
    [ProducesResponseType(typeof(SigmaEngineConfigResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> ImportConfig(
        [FromBody] ImportSigmaEngineConfigRequest? request,
        CancellationToken cancellationToken)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Sigma Engine Config Import Payload",
                Detail = "A valid JSON configuration import payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            var result = await _configService.ImportConfigAsync(request, ResolveActor(), cancellationToken).ConfigureAwait(false);
            if (HttpContext != null)
            {
                HttpContext.Items[WebAuditMiddleware.AuditDetailKey] = result.AuditSummary;
            }

            return Ok(result.Config);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Sigma Engine Configuration Import",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (ControlPlanePersistenceException)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Control-Plane Persistence Unavailable",
                Detail = "PostgreSQL control-plane persistence is unavailable. Operation failed closed.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (IOException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Persistence or Audit Storage Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (NotSupportedException ex)
        {
            return StatusCode(StatusCodes.Status501NotImplemented, new ProblemDetails
            {
                Title = "Runtime Routing Updates Not Supported",
                Detail = ex.Message,
                Status = StatusCodes.Status501NotImplemented
            });
        }
    }

    /// <summary>
    /// Computes a read-only dry-run impact preview comparing current vs proposed Sigma routing/mode settings
    /// (bucket rule counts before vs after, and optional single-event match delta) without persisting or mutating state.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsRead)]
    [HttpPost("dry-run")]
    [RequestSizeLimit(MaxDryRunPayloadBytes)]
    [ProducesResponseType(typeof(SigmaEngineDryRunResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> DryRunConfig(
        [FromBody] SigmaEngineDryRunRequest? request,
        [FromServices] ISigmaExplainService explainService,
        CancellationToken cancellationToken)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Dry-Run Payload",
                Detail = "A JSON dry-run configuration preview payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        bool allowStoredEventLookup = User?.HasClaim(SiemPermissions.ClaimType, SiemPermissions.LogsRead) ?? false;

        try
        {
            var result = await explainService
                .DryRunConfigAsync(request, allowStoredEventLookup, cancellationToken)
                .ConfigureAwait(false);
            return Ok(result);
        }
        catch (UnauthorizedAccessException ex)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Stored Event Access Denied",
                Detail = ex.Message,
                Status = StatusCodes.Status403Forbidden
            });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Recent Event Not Found",
                Detail = ex.Message,
                Status = StatusCodes.Status404NotFound
            });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Dry-Run Sigma Engine Configuration",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    private string ResolveActor()
    {
        return User?.Identity?.Name
            ?? User?.FindFirst("preferred_username")?.Value
            ?? User?.FindFirst(ClaimTypes.Name)?.Value
            ?? User?.FindFirst("sub")?.Value
            ?? "admin";
    }
}

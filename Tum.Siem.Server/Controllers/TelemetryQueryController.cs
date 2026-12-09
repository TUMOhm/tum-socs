// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Identity;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Dashboard;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.Serialization;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Scoped Read-Only Telemetry Query API, JSON Export, and Read-Only API Key management
/// for external Grafana dashboards and custom web applications (strictly read-only, no HTML/JS execution).
/// </summary>
[Authorize]
[ApiController]
[Route("api/telemetry")]
[Produces("application/json")]
public sealed class TelemetryQueryController : ControllerBase
{
    private static readonly JsonSerializerOptions ExportJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly ILogQueryStore _queryStore;
    private readonly IThreatAnalyticsEngine _analytics;
    private readonly IReadOnlyApiKeyService _apiKeys;

    public TelemetryQueryController(
        ILogQueryStore queryStore,
        IThreatAnalyticsEngine analytics,
        IReadOnlyApiKeyService apiKeys)
    {
        _queryStore = queryStore ?? throw new ArgumentNullException(nameof(queryStore));
        _analytics = analytics ?? throw new ArgumentNullException(nameof(analytics));
        _apiKeys = apiKeys ?? throw new ArgumentNullException(nameof(apiKeys));
    }

    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("query")]
    [ProducesResponseType(typeof(EventQueryResult), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> QueryTelemetry(
        [FromQuery] string? q = "*",
        [FromQuery] DateTimeOffset? fromUtc = null,
        [FromQuery] DateTimeOffset? toUtc = null,
        [FromQuery] int limit = 100,
        [FromQuery] int offset = 0,
        CancellationToken cancellationToken = default)
    {
        DateTimeOffset to = (toUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        DateTimeOffset from = (fromUtc ?? to.AddHours(-24)).ToUniversalTime();
        if (from > to)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Time Range",
                Detail = "fromUtc must be earlier than or equal to toUtc.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var result = await _queryStore.QueryAsync(new EventQueryRequest
        {
            Query = string.IsNullOrWhiteSpace(q) ? "*" : q.Trim(),
            Limit = Math.Clamp(limit, 1, 1000),
            Offset = Math.Max(0, offset),
            FromUtc = from,
            ToUtc = to
        }, cancellationToken);

        return Ok(result);
    }

    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("export")]
    [Produces("application/json")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> ExportTelemetryJson(
        [FromQuery] string? q = "*",
        [FromQuery] DateTimeOffset? fromUtc = null,
        [FromQuery] DateTimeOffset? toUtc = null,
        [FromQuery] int limit = 500,
        CancellationToken cancellationToken = default)
    {
        DateTimeOffset to = (toUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        DateTimeOffset from = (fromUtc ?? to.AddHours(-24)).ToUniversalTime();
        if (from > to)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Time Range",
                Detail = "fromUtc must be earlier than or equal to toUtc.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var result = await _queryStore.QueryAsync(new EventQueryRequest
        {
            Query = string.IsNullOrWhiteSpace(q) ? "*" : q.Trim(),
            Limit = Math.Clamp(limit, 1, 1000),
            Offset = 0,
            FromUtc = from,
            ToUtc = to
        }, cancellationToken);

        if (Response?.Headers != null)
        {
            Response.Headers.XContentTypeOptions = "nosniff";
            Response.Headers.CacheControl = "no-store";
        }

        var payload = new TelemetryExportResponse
        {
            ExportedAtUtc = DateTimeOffset.UtcNow,
            Query = string.IsNullOrWhiteSpace(q) ? "*" : q.Trim(),
            FromUtc = from,
            ToUtc = to,
            Total = result.TotalMatched,
            Returned = result.Items.Count,
            Items = result.Items
        };

        byte[] bytes = Encoding.UTF8.GetBytes(ServerAotJson.Serialize(payload, ExportJsonOptions));
        return File(bytes, "application/json; charset=utf-8", $"tum-telemetry-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.json");
    }

    [Authorize(Policy = SiemPermissions.RadarRead)]
    [HttpGet("summary")]
    [ProducesResponseType(typeof(ThreatDashboardSummary), StatusCodes.Status200OK)]
    public IActionResult GetTelemetrySummary()
    {
        return Ok(_analytics.GetDashboardSummary());
    }

    [Authorize(Policy = SiemPermissions.SettingsRead)]
    [HttpGet("keys")]
    [ProducesResponseType(typeof(IReadOnlyList<ReadOnlyApiKeyDto>), StatusCodes.Status200OK)]
    public IActionResult ListReadOnlyKeys()
    {
        return Ok(_apiKeys.ListKeys(GetCallerTenant()));
    }

    [Authorize(Policy = SiemPermissions.SettingsManage)]
    [HttpPost("keys")]
    [ProducesResponseType(typeof(CreateReadOnlyApiKeyResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult CreateReadOnlyKey([FromBody] CreateReadOnlyApiKeyRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Request",
                Detail = "Request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            string caller = User?.Identity?.Name ?? "admin";
            var created = _apiKeys.CreateKey(request, caller, GetCallerTenant());
            return Created($"/api/telemetry/keys/{created.Key.KeyId}", created);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Read-Only API Key Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    [Authorize(Policy = SiemPermissions.SettingsManage)]
    [HttpDelete("keys/{keyId}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult RevokeReadOnlyKey(string keyId)
    {
        return _apiKeys.RevokeKey(keyId, GetCallerTenant())
            ? NoContent()
            : NotFound();
    }

    private string GetCallerTenant() =>
        User?.FindFirst(BearerAuthenticationDefaults.TenantClaimType)?.Value ?? TenantIds.Default;
}

public sealed record TelemetryExportResponse
{
    public DateTimeOffset ExportedAtUtc { get; init; }
    public string? Query { get; init; }
    public DateTimeOffset FromUtc { get; init; }
    public DateTimeOffset ToUtc { get; init; }
    public long Total { get; init; }
    public int Returned { get; init; }
    public IReadOnlyList<TumLogEntry>? Items { get; init; }
}

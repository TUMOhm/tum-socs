// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Audit;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Query and export API for the Audit.NET-inspired Web Usage &amp; Operator Activity Audit Trail.
/// Strictly gated behind <see cref="SiemPermissions.AuditRead"/>.
/// </summary>
[ApiController]
[Route("api/audit")]
[Authorize(Policy = SiemPermissions.AuditRead)]
public sealed class AuditController : ControllerBase
{
    private readonly IWebAuditService _auditService;

    public AuditController(IWebAuditService auditService)
    {
        _auditService = auditService ?? throw new ArgumentNullException(nameof(auditService));
    }

    /// <summary>
    /// Returns paginated operator/API web activity audit logs with summary analytics and hash-chain validity status.
    /// </summary>
    [HttpGet("web")]
    [ProducesResponseType(typeof(WebAuditQueryResponse), StatusCodes.Status200OK)]
    public ActionResult<WebAuditQueryResponse> QueryWebAudit(
        [FromQuery] string? username = null,
        [FromQuery] string? method = null,
        [FromQuery] string? pathContains = null,
        [FromQuery] string? actionCategory = null,
        [FromQuery] string? outcome = null,
        [FromQuery] string? eventSeverity = null,
        [FromQuery] bool includePolling = true,
        [FromQuery] int? minStatus = null,
        [FromQuery] int? maxStatus = null,
        [FromQuery] DateTimeOffset? fromUtc = null,
        [FromQuery] DateTimeOffset? toUtc = null,
        [FromQuery] int limit = 100,
        [FromQuery] int offset = 0)
    {
        var filter = new WebAuditQueryFilter
        {
            Username = username,
            Method = method,
            PathContains = pathContains,
            ActionCategory = actionCategory,
            Outcome = outcome,
            EventSeverity = eventSeverity,
            IncludePolling = includePolling,
            MinStatus = minStatus,
            MaxStatus = maxStatus,
            FromUtc = fromUtc,
            ToUtc = toUtc,
            Limit = limit,
            Offset = offset
        };

        return Ok(_auditService.Query(filter));
    }

    /// <summary>
    /// Exports matching web audit records as CSV or JSON with RFC 4180 CSV formula injection protection.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AuditExport)]
    [HttpGet("web/export")]
    public IActionResult ExportWebAudit(
        [FromQuery] string format = "csv",
        [FromQuery] string? username = null,
        [FromQuery] string? method = null,
        [FromQuery] string? pathContains = null,
        [FromQuery] string? actionCategory = null,
        [FromQuery] string? outcome = null,
        [FromQuery] string? eventSeverity = null,
        [FromQuery] bool includePolling = true,
        [FromQuery] int? minStatus = null,
        [FromQuery] int? maxStatus = null,
        [FromQuery] DateTimeOffset? fromUtc = null,
        [FromQuery] DateTimeOffset? toUtc = null,
        [FromQuery] int limit = 2000)
    {
        string normalizedFormat = string.Equals(format?.Trim(), "json", StringComparison.OrdinalIgnoreCase)
            ? "json"
            : "csv";

        var filter = new WebAuditQueryFilter
        {
            Username = username,
            Method = method,
            PathContains = pathContains,
            ActionCategory = actionCategory,
            Outcome = outcome,
            EventSeverity = eventSeverity,
            IncludePolling = includePolling,
            MinStatus = minStatus,
            MaxStatus = maxStatus,
            FromUtc = fromUtc,
            ToUtc = toUtc,
            Limit = limit
        };

        byte[] payload = _auditService.Export(filter, normalizedFormat);
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
        string contentType = normalizedFormat == "json" ? "application/json" : "text/csv; charset=utf-8";
        string fileName = $"tum-web-audit-{stamp}.{normalizedFormat}";

        return File(payload, contentType, fileName);
    }
}

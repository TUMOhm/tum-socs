// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Exposes continuous background SIEM self-monitoring state (health conditions and silent assets),
/// scoped strictly to the authenticated caller's tenant.
/// </summary>
[Authorize]
[ApiController]
[Route("api/self-monitoring")]
[Produces("application/json")]
public sealed class SelfMonitoringController : ControllerBase
{
    private readonly ISelfMonitoringService _selfMonitoring;
    private readonly ITenantContext? _tenantContext;

    public SelfMonitoringController(
        ISelfMonitoringService selfMonitoring,
        ITenantContext? tenantContext = null)
    {
        _selfMonitoring = selfMonitoring ?? throw new ArgumentNullException(nameof(selfMonitoring));
        _tenantContext = tenantContext;
    }

    /// <summary>
    /// Returns the latest self-monitoring conditions, silent agents, silent log sources, and active thresholds
    /// for the caller's tenant.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RadarRead)]
    [HttpGet]
    [ProducesResponseType(typeof(SelfMonitoringSnapshotDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    public IActionResult GetStatus()
    {
        string tenantId = _tenantContext?.TenantId ?? TenantIds.Default;
        return Ok(_selfMonitoring.GetSnapshot(tenantId));
    }
}

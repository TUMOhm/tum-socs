// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Server.Controllers;

/// <summary>OT hygiene and drift: deterministic statistical baselines and the alerts they raised.</summary>
[ApiController]
[Route("api/ot/drift")]
[Produces("application/json")]
public sealed class OtDriftController : ControllerBase
{
    private readonly IOtDriftMonitor _detector;

    public OtDriftController(IOtDriftMonitor detector)
        => _detector = detector ?? throw new ArgumentNullException(nameof(detector));

    /// <summary>Recent OT alerts, newest first.</summary>
    [Authorize(Policy = SiemPermissions.OtRead)]
    [HttpGet("alerts")]
    [ProducesResponseType(typeof(IReadOnlyList<OtDriftAlert>), StatusCodes.Status200OK)]
    public IActionResult Alerts([FromQuery] int limit = 100) => Ok(_detector.RecentAlerts(limit));

    /// <summary>Learned baselines per device, metric and shift, with their learning/active state.</summary>
    [Authorize(Policy = SiemPermissions.OtRead)]
    [HttpGet("baselines")]
    [ProducesResponseType(typeof(IReadOnlyList<OtBaseline>), StatusCodes.Status200OK)]
    public IActionResult Baselines() => Ok(_detector.Baselines());

    /// <summary>Drops a device's baselines so it relearns (after maintenance or recalibration).</summary>
    [Authorize(Policy = SiemPermissions.OtManage)]
    [HttpPost("baselines/{deviceId}/reset")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public IActionResult Reset(string deviceId) => Ok(new { deviceId, removed = _detector.Reset(deviceId) });
}

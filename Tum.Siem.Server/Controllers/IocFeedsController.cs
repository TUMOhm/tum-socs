// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Platform-administrator-only status of the threat-intelligence IOC feeds (counts, last sync, last error). The feeds
/// are shared across tenants, so a tenant administrator is refused.
/// </summary>
[Authorize(Roles = "Admin")]
[ApiController]
[Route("api/threat-intel/ioc/feeds")]
[Produces("application/json")]
public sealed class IocFeedsController : ControllerBase
{
    private readonly IIocFeedStatusView _feeds;
    private readonly ITenantContext? _tenantContext;

    public IocFeedsController(IIocFeedStatusView feeds, ITenantContext? tenantContext = null)
    {
        _feeds = feeds ?? throw new ArgumentNullException(nameof(feeds));
        _tenantContext = tenantContext;
    }

    [Authorize(Policy = SiemPermissions.SettingsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<IocFeedStatusDto>), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    public IActionResult GetStatus()
    {
        if ((_tenantContext?.TenantId ?? TenantIds.Default) != TenantIds.Default)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Platform Administrator Required",
                Detail = "Threat-intelligence feeds are shared across tenants and can only be inspected by platform administrators.",
                Status = StatusCodes.Status403Forbidden
            });
        }

        return Ok(_feeds.GetStatus());
    }
}

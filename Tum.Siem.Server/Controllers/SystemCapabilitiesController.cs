// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.System;
using Tum.Siem.Application.Ports.System;

namespace Tum.Siem.Server.Controllers;

[ApiController]
[Route("api/system/capabilities")]
[Produces("application/json")]
public sealed class SystemCapabilitiesController : ControllerBase
{
    private readonly ISystemCapabilitiesProvider _capabilities;

    public SystemCapabilitiesController(ISystemCapabilitiesProvider capabilities)
    {
        _capabilities = capabilities ?? throw new ArgumentNullException(nameof(capabilities));
    }

    [HttpGet]
    [AllowAnonymous]
    [ProducesResponseType(typeof(SystemCapabilitiesResult), StatusCodes.Status200OK)]
    public ActionResult<SystemCapabilitiesResult> Get()
    {
        SystemCapabilitiesResult caps = _capabilities.GetCapabilities();
        bool isAuthenticated = User?.Identity?.IsAuthenticated == true;
        return Ok(isAuthenticated
            ? caps
            : caps with { LicensedOrganization = null });
    }
}

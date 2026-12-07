// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;

namespace Tum.Siem.Server.Controllers;

/// <summary>Risk-based alerting view: identities (human and non-human) ranked by risk accumulated over the window.</summary>
[ApiController]
[Route("api/identity/risk")]
public sealed class IdentityRiskController : ControllerBase
{
    private readonly IIdentityRiskView _scorer;

    public IdentityRiskController(IIdentityRiskView scorer) => _scorer = scorer ?? throw new ArgumentNullException(nameof(scorer));

    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<IdentityRiskDto>), StatusCodes.Status200OK)]
    public IActionResult Top([FromQuery] int limit = 50) => Ok(_scorer.Top(limit));
}

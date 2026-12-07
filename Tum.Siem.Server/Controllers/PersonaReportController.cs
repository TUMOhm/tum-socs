// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>Executive / IT ops / technical-appendix reports from the same telemetry (compliance:read).</summary>
[ApiController]
[Route("api/reports/persona")]
[Produces("application/json")]
public sealed class PersonaReportController : ControllerBase
{
    private readonly IPersonaReportService _reports;

    public PersonaReportController(IPersonaReportService reports) => _reports = reports ?? throw new ArgumentNullException(nameof(reports));

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet]
    [ProducesResponseType(typeof(PersonaReportResponse), StatusCodes.Status200OK)]
    public async Task<IActionResult> Get([FromQuery] int days = 30, CancellationToken cancellationToken = default)
        => Ok(await _reports.BuildAsync(days, cancellationToken));
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Endpoint;

namespace Tum.Siem.Server.Controllers;

/// <summary>CISA KEV: the fleet's actively exploited findings with remediation due dates, plus catalog sync/import.</summary>
[ApiController]
[Route("api/vulnerabilities/kev")]
public sealed class KevController : ControllerBase
{
    private const int MaxImportBytes = 8 * 1024 * 1024;
    private readonly IKevPrioritizerService _kev;

    public KevController(IKevPrioritizerService kev) => _kev = kev ?? throw new ArgumentNullException(nameof(kev));

    [Authorize(Policy = SiemPermissions.PostureRead)]
    [HttpGet]
    [ProducesResponseType(typeof(KevUrgentQueueResponse), StatusCodes.Status200OK)]
    public IActionResult GetUrgentQueue() => Ok(_kev.GetUrgentQueue());

    [Authorize(Policy = SiemPermissions.PostureScan)]
    [HttpPost("sync")]
    [ProducesResponseType(typeof(KevSyncResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(KevSyncResult), StatusCodes.Status502BadGateway)]
    public async Task<IActionResult> Sync(CancellationToken cancellationToken)
    {
        var result = await _kev.SyncAsync(cancellationToken);
        return result.Succeeded ? Ok(result) : StatusCode(StatusCodes.Status502BadGateway, result);
    }

    /// <summary>Imports a KEV catalog JSON body (for deployments without internet access).</summary>
    [Authorize(Policy = SiemPermissions.PostureScan)]
    [HttpPost("import")]
    [RequestSizeLimit(MaxImportBytes)]
    [ProducesResponseType(typeof(KevSyncResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(KevSyncResult), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Import(CancellationToken cancellationToken)
    {
        using var reader = new StreamReader(Request.Body);
        string json = await reader.ReadToEndAsync(cancellationToken);
        var result = _kev.Import(json);
        return result.Succeeded ? Ok(result) : BadRequest(result);
    }
}

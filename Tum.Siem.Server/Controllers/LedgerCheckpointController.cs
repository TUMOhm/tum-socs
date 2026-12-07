// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Audit;

namespace Tum.Siem.Server.Controllers;

/// <summary>Signed ledger checkpoints: evidence an auditor can keep and verify offline with the public key.</summary>
[ApiController]
[Route("api/audit/ledger-checkpoint")]
[Produces("application/json")]
public sealed class LedgerCheckpointController : ControllerBase
{
    private readonly ILedgerCheckpointService _checkpoints;

    public LedgerCheckpointController(ILedgerCheckpointService checkpoints)
        => _checkpoints = checkpoints ?? throw new ArgumentNullException(nameof(checkpoints));

    [Authorize(Policy = SiemPermissions.AuditExport)]
    [HttpPost]
    [ProducesResponseType(typeof(SignedLedgerCheckpoint), StatusCodes.Status200OK)]
    public async Task<ActionResult<SignedLedgerCheckpoint>> Create(CancellationToken cancellationToken)
        => Ok(await _checkpoints.CreateAsync(cancellationToken));

    [Authorize(Policy = SiemPermissions.AuditRead)]
    [HttpPost("verify")]
    public ActionResult Verify([FromBody] SignedLedgerCheckpoint checkpoint)
        => Ok(new { valid = _checkpoints.Verify(checkpoint) });
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Serialization;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Administrator-only appliance self-diagnostics endpoint (<c>GET /api/diagnostics</c>).
/// Fails closed on authentication/authorization and serializes responses with source-generated JSON metadata.
/// </summary>
[Authorize(Policy = SiemPermissions.SettingsRead)]
[ApiController]
[Route("api/diagnostics")]
[Produces("application/json")]
public sealed class DiagnosticsController : ControllerBase
{
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web);

    private readonly IApplianceDiagnosticsService _diagnostics;

    public DiagnosticsController(IApplianceDiagnosticsService diagnostics)
    {
        _diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
    }

    /// <summary>
    /// Runs appliance self-diagnostics (ClickHouse, NTP clock, TLS certificates/CRLs,
    /// WORM ledger integrity, PostgreSQL control plane, and listener ports).
    /// </summary>
    [HttpGet]
    [EnableRateLimiting(ServiceCollectionExtensions.StatusRateLimitPolicyName)]
    [ProducesResponseType(typeof(DiagnosticsReport), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    public async Task<IActionResult> GetDiagnostics(CancellationToken cancellationToken)
    {
        // Fail closed for read-only API key callers even if scopes change in future.
        if (User?.HasClaim(BearerAuthenticationDefaults.AuthSourceClaimType, "api_key") == true ||
            User?.IsInRole("ReadOnlyApiKey") == true)
        {
            return Forbid();
        }

        DiagnosticsReport report = await _diagnostics.RunDiagnosticsAsync(cancellationToken).ConfigureAwait(false);
        string json = ServerAotJson.Serialize(report, WebJsonOptions);
        return Content(json, "application/json; charset=utf-8");
    }
}

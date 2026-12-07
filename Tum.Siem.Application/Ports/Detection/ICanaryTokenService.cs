// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Deception engineering: mint and revoke canary tokens and decoy routes, and raise a Critical alert whenever one is
/// seen (in ingested telemetry, as a bearer credential, or as a request to a decoy route).
/// </summary>
public interface ICanaryTokenService
{
    CanaryTokenDto Mint(MintCanaryTokenRequest request, string? actor);

    IReadOnlyList<CanaryTokenDto> List();

    bool Revoke(string id);

    /// <summary>The active canary whose value occurs in <paramref name="text"/>, if any (ordinal, exact value).</summary>
    CanaryTokenDto? FindIn(string? text);

    /// <summary>The active decoy route for this request path, if any.</summary>
    CanaryTokenDto? FindDecoyRoute(string? path);

    /// <summary>Records the sighting and dispatches a Critical alert with the source context.</summary>
    Task ReportTriggerAsync(CanaryTokenDto token, string channel, string sourceIp, string context, CancellationToken cancellationToken = default);
}

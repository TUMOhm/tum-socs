// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Checks cited events against the log store: each must exist with the cited tamper_proof_hash (and timestamp, within
/// a second). Unverified citations come back rejected with the reason; an unreachable store verifies nothing.
/// </summary>
public interface IEvidenceCitationVerifier
{
    Task<EvidenceCitationVerification> VerifyAsync(IReadOnlyList<EvidenceCitation> citations, CancellationToken cancellationToken = default);
}

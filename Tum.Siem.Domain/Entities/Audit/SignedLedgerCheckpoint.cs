// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;

namespace Tum.Siem.Domain.Entities.Audit;

/// <summary>The ledger head at one moment, signed by the custody key.</summary>
public sealed record SignedLedgerCheckpoint
{
    public long? TotalEntryCount { get; init; }
    public string LatestEntryHash { get; init; } = string.Empty;
    public string LatestMerkleRoot { get; init; } = string.Empty;
    public DateTimeOffset? LatestEntryUtc { get; init; }
    public bool ChainIntact { get; init; }
    public DateTimeOffset SignedAtUtc { get; init; }
    public string KeyId { get; init; } = string.Empty;
    public string Algorithm { get; init; } = string.Empty;
    public string KeyBackend { get; init; } = string.Empty;
    public string PublicKeySpkiBase64 { get; init; } = string.Empty;
    public string SignatureBase64 { get; init; } = string.Empty;

    /// <summary>The exact bytes that are signed: one field per line, invariant formats.</summary>
    public string CanonicalPayload() => string.Join('\n',
        "tum-ledger-checkpoint/v2",
        TotalEntryCount?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "-",
        LatestEntryHash,
        LatestMerkleRoot,
        LatestEntryUtc?.UtcDateTime.ToString("O") ?? "-",
        ChainIntact ? "intact" : "broken",
        SignedAtUtc.UtcDateTime.ToString("O"),
        KeyId,
        Algorithm,
        KeyBackend);   // the custody claim is signed too, so it cannot be edited
}

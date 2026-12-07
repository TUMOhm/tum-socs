// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Audit;

namespace Tum.Siem.Application.Ports.Audit;

/// <summary>
/// Custody of the evidence-signing key. Callers ask for signatures; the private key never leaves the custodian,
/// so a software key today and an HSM / PKCS#11 / cloud KMS key later implement the same contract.
/// </summary>
public interface IKeyCustody
{
    /// <summary>Short id of the current key (first 16 hex chars of SHA-256 over its public key).</summary>
    string KeyId { get; }

    /// <summary>e.g. "ECDSA-P256-SHA256".</summary>
    string Algorithm { get; }

    /// <summary>Where the private key lives, e.g. "software-file" or "hsm-pkcs11".</summary>
    string Backend { get; }

    /// <summary>The public key as DER SubjectPublicKeyInfo, for offline verification.</summary>
    byte[] PublicKeySpki { get; }

    byte[] Sign(byte[] data);

    bool Verify(byte[] data, byte[] signature);
}

/// <summary>Signs the ledger head so an auditor can prove later what the chain looked like at a point in time.</summary>
public interface ILedgerCheckpointService
{
    Task<SignedLedgerCheckpoint> CreateAsync(CancellationToken cancellationToken = default);

    /// <summary>True when the signature is valid under the current custody key and the key ids match.</summary>
    bool Verify(SignedLedgerCheckpoint checkpoint);
}

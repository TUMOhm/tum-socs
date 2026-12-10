// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Operations;

/// <summary>
/// Metadata about a configured HTTP/HTTPS server certificate discovered from host configuration.
/// Secret fields (<see cref="Password"/>) are used solely for local PKCS#12 loading and never serialized into reports.
/// </summary>
public sealed record ConfiguredTlsCertificateInfo(
    string Name,
    string? CertificatePath,
    string? KeyPath,
    string? Password,
    string? ExpectedHostName);

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Runs on-demand appliance self-diagnostics covering ClickHouse storage, NTP clock sync,
/// TLS certificates and CRLs, WORM ledger integrity, PostgreSQL control plane, and listener ports.
/// </summary>
public interface IApplianceDiagnosticsService
{
    Task<DiagnosticsReport> RunDiagnosticsAsync(CancellationToken cancellationToken = default);

    Task<DiagnosticsReport> RunDiagnosticsAsync(DiagnosticsExecutionMode mode, CancellationToken cancellationToken = default)
        => RunDiagnosticsAsync(cancellationToken);
}

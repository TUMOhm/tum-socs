// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Application port for reading, updating, exporting, importing, and restoring runtime Sigma engine
/// logsource routing configuration (1-hop alias map and extra global-bucket products).
/// </summary>
public interface ISigmaEngineConfigService
{
    /// <summary>
    /// Restores persisted runtime configuration from control-plane storage (or fallback JSON file)
    /// into the Sigma engine at startup before serving requests.
    /// </summary>
    void RestorePersistedConfig();

    /// <summary>
    /// Returns the currently active runtime configuration, immutable boot-time hard caps, and metadata.
    /// </summary>
    SigmaEngineConfigResponse GetConfig();

    /// <summary>
    /// Validates, persists, appends a WORM audit trail entry, and atomically applies an updated configuration.
    /// </summary>
    Task<SigmaEngineConfigUpdateResult> UpdateConfigAsync(
        UpdateSigmaEngineConfigRequest request,
        string actor,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Builds a portable JSON-serializable export snapshot of the active runtime configuration.
    /// </summary>
    SigmaEngineConfigExportDto ExportConfig();

    /// <summary>
    /// Validates an imported JSON configuration all-or-nothing, persists it, appends a WORM audit trail entry,
    /// and atomically applies it to the Sigma engine.
    /// </summary>
    Task<SigmaEngineConfigUpdateResult> ImportConfigAsync(
        ImportSigmaEngineConfigRequest request,
        string actor,
        CancellationToken cancellationToken = default);
}

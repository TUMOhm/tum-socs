// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Periodically synchronizes persisted Sigma logsource routing configuration from the shared control-plane store
/// so multi-replica nodes pick up committed updates without restarts and nodes that booted during a store/file
/// outage automatically recover routing and rebuild correlation windows once storage is available.
/// </summary>
public sealed class SigmaEngineConfigSyncWorker : BackgroundService
{
    public static readonly TimeSpan DefaultRecoveryPollInterval = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan DefaultReplicaPollInterval = TimeSpan.FromSeconds(5);

    private readonly SigmaEngineConfigService _configService;
    private readonly ILogger<SigmaEngineConfigSyncWorker> _logger;
    private readonly TimeSpan _recoveryPollInterval;
    private readonly TimeSpan _replicaPollInterval;

    public SigmaEngineConfigSyncWorker(
        SigmaEngineConfigService configService,
        ILogger<SigmaEngineConfigSyncWorker>? logger = null,
        TimeSpan? recoveryPollInterval = null,
        TimeSpan? replicaPollInterval = null)
    {
        _configService = configService ?? throw new ArgumentNullException(nameof(configService));
        _logger = logger ?? NullLogger<SigmaEngineConfigSyncWorker>.Instance;
        _recoveryPollInterval = recoveryPollInterval ?? DefaultRecoveryPollInterval;
        _replicaPollInterval = replicaPollInterval ?? DefaultReplicaPollInterval;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // In single-node file mode with startup already restored, no periodic polling is required.
        if (!_configService.HasSharedControlPlaneStore && !_configService.IsStartupRestorePending)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan delay = _configService.IsStartupRestorePending
                ? _recoveryPollInterval
                : _replicaPollInterval;

            try
            {
                await Task.Delay(delay, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }

            try
            {
                _configService.TrySyncFromStore(replayCorrelationsIfPending: true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "Background Sigma engine configuration sync iteration failed; will retry.");
            }

            if (!_configService.HasSharedControlPlaneStore && !_configService.IsStartupRestorePending)
            {
                break;
            }
        }
    }
}

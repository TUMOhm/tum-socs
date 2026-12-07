// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Log.Core.Interfaces;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Attaches the kernel file and packet probes when the server starts (Siem:Ebpf:KernelProbes:Enabled) and logs whether
/// they attached; when they cannot, the reason is logged and shown in the monitors' statistics, and the server runs on.
/// </summary>
public sealed class KernelProbeHostedService : IHostedService
{
    private readonly IEbpfFileHookMonitor _files;
    private readonly IEbpfPacketSniffer _packets;
    private readonly ILogger<KernelProbeHostedService> _logger;

    public KernelProbeHostedService(IEbpfFileHookMonitor files, IEbpfPacketSniffer packets, ILogger<KernelProbeHostedService> logger)
    {
        _files = files;
        _packets = packets;
        _logger = logger;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await _files.StartAsync(cancellationToken).ConfigureAwait(false);
        await _packets.StartAsync(cancellationToken).ConfigureAwait(false);
        Report("file", _files.GetStatistics().KernelProbeStatus);
        Report("packet", _packets.GetStatistics().KernelProbeStatus);
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        await _packets.StopAsync(cancellationToken).ConfigureAwait(false);
        await _files.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    private void Report(string kind, string status)
    {
        if (status == "attached")
        {
            _logger.LogInformation("Kernel eBPF {Kind} probes attached.", kind);
        }
        else
        {
            _logger.LogWarning("Kernel eBPF {Kind} probes not running: {Status}", kind, status);
        }
    }
}

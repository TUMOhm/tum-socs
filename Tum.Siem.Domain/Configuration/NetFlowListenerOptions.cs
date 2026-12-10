// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// NetFlow (v5/v9) and IPFIX (v10) UDP collector settings, bound from <c>Siem:NetFlow</c>
/// (environment: <c>Siem__NetFlow__UdpPort</c>, ...).
/// Enabled only when <see cref="UdpPort"/> is set (container convention: <c>2055</c>).
/// </summary>
public sealed class NetFlowListenerOptions
{
    public const string SectionName = "Siem:NetFlow";

    /// <summary>UDP port for NetFlow v5/v9 and IPFIX (conventionally 2055). Null disables the listener.</summary>
    public int? UdpPort { get; set; }

    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>Maximum datagrams buffered between the UDP socket and the parser/ingestion consumer.</summary>
    public int QueueCapacity { get; set; } = 50_000;

    /// <summary>Maximum datagram payload bytes buffered in the queue (default 64 MiB).</summary>
    public long MaxQueueBytes { get; set; } = 64L * 1024 * 1024;

    /// <summary>Maximum accepted UDP datagram size in bytes.</summary>
    public int MaxDatagramBytes { get; set; } = 8192;

    /// <summary>Maximum flow records accepted from a single NetFlow/IPFIX packet.</summary>
    public int MaxRecordsPerPacket { get; set; } = 512;

    /// <summary>Maximum number of cached NetFlow v9 / IPFIX templates across exporters.</summary>
    public int MaxTemplateCacheEntries { get; set; } = 4096;

    /// <summary>Maximum field specifiers allowed in a single NetFlow v9 / IPFIX template.</summary>
    public int MaxTemplateFields { get; set; } = 64;

    /// <summary>Idle expiration in seconds for cached NetFlow v9 / IPFIX templates.</summary>
    public int TemplateTimeoutSeconds { get; set; } = 1800;

    /// <summary>
    /// Multi-tenancy: maps CIDR ranges (e.g. <c>10.20.0.0/16</c> or <c>fd00:20::/32</c>) to tenant IDs.
    /// </summary>
    public List<NetFlowTenantSource> TenantSources { get; set; } = new();

    public bool IsEnabled => UdpPort.HasValue;

    /// <summary>
    /// Validates listener bounds, bind address, and configured UDP port.
    /// </summary>
    /// <exception cref="InvalidOperationException">Invalid configuration.</exception>
    public void Validate()
    {
        if (UdpPort is < 1 or > 65535)
        {
            throw new InvalidOperationException($"{SectionName}:UdpPort must be between 1 and 65535.");
        }

        if (string.IsNullOrWhiteSpace(BindAddress) || !IPAddress.TryParse(BindAddress.Trim(), out _))
        {
            throw new InvalidOperationException($"{SectionName}:BindAddress must be a valid IP address.");
        }

        EnsurePositive(QueueCapacity, nameof(QueueCapacity));
        EnsurePositive(MaxQueueBytes, nameof(MaxQueueBytes));
        EnsurePositive(MaxDatagramBytes, nameof(MaxDatagramBytes));
        EnsurePositive(MaxRecordsPerPacket, nameof(MaxRecordsPerPacket));
        EnsurePositive(MaxTemplateCacheEntries, nameof(MaxTemplateCacheEntries));
        EnsurePositive(MaxTemplateFields, nameof(MaxTemplateFields));
        EnsurePositive(TemplateTimeoutSeconds, nameof(TemplateTimeoutSeconds));
    }

    private static void EnsurePositive(long value, string propertyName)
    {
        if (value < 1)
        {
            throw new InvalidOperationException($"{SectionName}:{propertyName} must be at least 1.");
        }
    }
}

public sealed class NetFlowTenantSource
{
    public string Cidr { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
}

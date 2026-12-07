// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Operations;

public enum ArchitectureTier
{
    SingleNodeLab = 1,
    EnterpriseCluster = 2,
    NationalFlashCrowd = 3
}

public sealed class DeploymentConfigDto
{
    public ArchitectureTier Tier { get; set; } = ArchitectureTier.EnterpriseCluster;
    public string DomainName { get; set; } = "siem.tum-enterprise.internal";
    public int HttpPort { get; set; } = 5200;
    public int SyslogUdpPort { get; set; } = 514;
    public int SyslogTcpPort { get; set; } = 514;
    public int WormRetentionDays { get; set; } = 90;
    /// <summary>
    /// Optional ClickHouse password; when omitted or blank, <see cref="Services.DeploymentGeneratorService"/> generates a CSPRNG password.
    /// </summary>
    public string ClickHousePassword { get; set; } = string.Empty;
    public string ClickHouseMemoryLimit { get; set; } = "16Gi";
    public bool EnableRedpandaQueue { get; set; } = true;
    public bool EnableSmartSamplingSurge { get; set; } = true;
    public int ReplicaCount { get; set; } = 2;
    public int StorageSizeGb { get; set; } = 200;
    public string NtpServerHost { get; set; } = "pool.ntp.org";
    public string TimeZone { get; set; } = "UTC";
}

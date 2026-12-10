// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// SNMP Trap receiver settings, bound from <c>Siem:SnmpTrap</c> (environment: <c>Siem__SnmpTrap__UdpPort</c>, ...).
/// Enabled only when <see cref="UdpPort"/> is configured. Fail-closed by default: v1/v2c traps are rejected unless
/// <see cref="AllowedCommunities"/> is populated or <see cref="AllowAnyCommunity"/> is explicitly enabled, and v3
/// traps require matching <see cref="V3Users"/> credentials without security-level downgrade.
/// </summary>
public sealed class SnmpTrapListenerOptions
{
    public const string SectionName = "Siem:SnmpTrap";
    public const int MinDatagramBytes = 512;
    public const int MaxAllowedDatagramBytes = 65_507;

    private int _maxDatagramBytes = 32_768;

    /// <summary>UDP port (standard 162; <c>0</c> binds an ephemeral port). When null, the listener is disabled.</summary>
    public int? UdpPort { get; set; }

    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>Maximum accepted UDP datagram size in bytes, clamped to [512, 65_507].</summary>
    public int MaxDatagramBytes
    {
        get => _maxDatagramBytes;
        set => _maxDatagramBytes = Math.Clamp(value, MinDatagramBytes, MaxAllowedDatagramBytes);
    }

    public int QueueCapacity { get; set; } = 50_000;

    public long MaxQueueBytes { get; set; } = 64L * 1024 * 1024;

    /// <summary>
    /// Multi-tenancy: traps from a sender inside <see cref="SnmpTenantSource.Cidr"/> belong to that tenant
    /// (most specific range wins); everything else goes to the default tenant.
    /// </summary>
    public List<SnmpTenantSource> TenantSources { get; set; } = new();

    /// <summary>When false (default), SNMPv1/v2c traps must match <see cref="AllowedCommunities"/>.</summary>
    public bool AllowAnyCommunity { get; set; }

    public List<string> AllowedCommunities { get; set; } = new();

    public List<SnmpV3UserOptions> V3Users { get; set; } = new();

    public bool IsEnabled => UdpPort.HasValue;
}

/// <summary>A sender range (e.g. 10.20.0.0/16 or fd00:20::/32) and the tenant its SNMP traps belong to.</summary>
public sealed class SnmpTenantSource
{
    public string Cidr { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
}

public enum SnmpV3SecurityLevel
{
    NoAuthNoPriv = 0,
    AuthNoPriv = 1,
    AuthPriv = 2
}

public enum SnmpV3AuthProtocol
{
    None = 0,
    HmacSha256 = 1,
    HmacSha1 = 2
}

public enum SnmpV3PrivProtocol
{
    None = 0,
    Aes128 = 1
}

public sealed class SnmpV3UserOptions
{
    public string Username { get; set; } = string.Empty;
    public SnmpV3SecurityLevel SecurityLevel { get; set; } = SnmpV3SecurityLevel.AuthPriv;
    public SnmpV3AuthProtocol AuthProtocol { get; set; } = SnmpV3AuthProtocol.HmacSha256;
    public string AuthPassphrase { get; set; } = string.Empty;
    public SnmpV3PrivProtocol PrivProtocol { get; set; } = SnmpV3PrivProtocol.Aes128;
    public string PrivPassphrase { get; set; } = string.Empty;
}

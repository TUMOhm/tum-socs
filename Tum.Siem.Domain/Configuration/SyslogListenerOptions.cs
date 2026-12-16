// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Syslog receiver settings, bound from <c>Siem:Syslog</c> (environment: <c>Siem__Syslog__UdpPort</c>, ...).
/// Each transport is enabled only when its port is set; with neither set the listener is not registered.
/// UDP/TCP syslog is unauthenticated plaintext (RFC 5426 / RFC 6587): expose those ports only on trusted networks,
/// and use <see cref="TlsPort"/> (RFC 5425) across untrusted ones.
/// </summary>
public sealed class SyslogListenerOptions
{
    public const string SectionName = "Siem:Syslog";

    /// <summary>UDP port (RFC 5426). <c>0</c> binds an ephemeral port.</summary>
    public int? UdpPort { get; set; }

    /// <summary>TCP port (RFC 6587, octet-counting or newline framing). <c>0</c> binds an ephemeral port.</summary>
    public int? TcpPort { get; set; }

    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>Concurrent TCP senders per transport (plaintext TCP and TLS each get this capacity); further connections are closed immediately.</summary>
    public int MaxTcpConnections { get; set; } = 256;

    /// <summary>Maximum concurrent TCP/TLS connections from a single peer IP address.</summary>
    public int MaxTcpConnectionsPerPeer { get; set; } = 32;

    /// <summary>A TCP connection that sends nothing for this long is closed.</summary>
    public int TcpIdleTimeoutSeconds { get; set; } = 300;

    /// <summary>
    /// Maximum time (in seconds) an incomplete syslog frame may remain unfinished once its first byte arrives.
    /// Partial reads do not renew this deadline.
    /// </summary>
    public int PartialFrameTimeoutSeconds { get; set; } = 30;

    /// <summary>
    /// Maximum messages buffered between the network and the ingestion pipeline (further capped by
    /// <see cref="MaxQueueBytes"/>). When either limit is reached, UDP messages are dropped and counted;
    /// TCP senders are slowed down (backpressure).
    /// </summary>
    public int QueueCapacity { get; set; } = 50_000;

    /// <summary>
    /// Maximum estimated UTF-16 payload bytes buffered in the queue (default 64 MiB), bounding worst-case
    /// memory even if every message is at the 32 KiB limit while allowing tens of thousands of typical
    /// syslog datagrams to ride out brief storage flush stalls.
    /// </summary>
    public long MaxQueueBytes { get; set; } = 64L * 1024 * 1024;

    /// <summary>
    /// Multi-tenancy: messages from a sender inside <see cref="SyslogTenantSource.Cidr"/> belong to that tenant (most
    /// specific range wins); everything else goes to the default tenant. A list, because IPv6 ranges contain ':'.
    /// </summary>
    public List<SyslogTenantSource> TenantSources { get; set; } = new();

    /// <summary>
    /// TLS port (RFC 5425, conventionally 6514): syslog over TCP inside TLS 1.2/1.3, same framing as <see cref="TcpPort"/>.
    /// Requires <see cref="TlsCertificatePath"/>.
    /// </summary>
    public int? TlsPort { get; set; }

    /// <summary>Server certificate: a PKCS#12 file (.pfx/.p12), or a PEM certificate with <see cref="TlsCertificateKeyPath"/>.</summary>
    public string? TlsCertificatePath { get; set; }

    /// <summary>PEM private key for a PEM <see cref="TlsCertificatePath"/>.</summary>
    public string? TlsCertificateKeyPath { get; set; }

    /// <summary>Password of the PKCS#12 file, if any. Supply via a secret, not appsettings.</summary>
    public string? TlsCertificatePassword { get; set; }

    /// <summary>
    /// Mutual TLS: a PEM CA certificate (bundle) that senders' client certificates must chain to. When set, the
    /// TLS listener requires a client certificate and rejects senders without one issued by this CA.
    /// </summary>
    public string? TlsClientCaPath { get; set; }

    /// <summary>
    /// Revocation for mutual TLS: PEM ("X509 CRL" blocks) or DER CRLs signed by the CAs in <see cref="TlsClientCaPath"/>.
    /// When set, a sender is rejected if its certificate is listed, its issuer has no CRL here, or that CRL is past its
    /// nextUpdate (fail closed: publish a fresh CRL before it expires). Both files are re-read when they change.
    /// </summary>
    public string? TlsClientCrlPath { get; set; }

    public bool IsEnabled => UdpPort.HasValue || TcpPort.HasValue || TlsPort.HasValue;
}

/// <summary>A sender range (e.g. 10.20.0.0/16 or fd00:20::/32) and the tenant its syslog belongs to.</summary>
public sealed class SyslogTenantSource
{
    public string Cidr { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
}

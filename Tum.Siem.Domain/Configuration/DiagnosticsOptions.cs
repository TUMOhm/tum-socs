// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Configuration options for the appliance self-diagnostics engine (<c>Siem:Diagnostics</c>).
/// Controls clock skew thresholds, TLS certificate expiry warning/failure windows, ClickHouse disk
/// usage watermarks, bounded probe timeouts, and optional extra certificate or CRL targets.
/// </summary>
public sealed class DiagnosticsOptions
{
    public const string SectionName = "Siem:Diagnostics";

    /// <summary>Absolute NTP clock skew (milliseconds) above which the clock check returns <c>warn</c> (default 1000 ms).</summary>
    public int ClockWarnSkewMs { get; set; } = 1_000;

    /// <summary>Absolute NTP clock skew (milliseconds) above which the clock check returns <c>fail</c> (default 5000 ms).</summary>
    public int ClockFailSkewMs { get; set; } = 5_000;

    /// <summary>SNTP query timeout in milliseconds (clamped 200..30000, default 2000 ms).</summary>
    public int NtpTimeoutMs { get; set; } = 2_000;

    /// <summary>SNTP UDP port (default 123).</summary>
    public int NtpPort { get; set; } = 123;

    /// <summary>Certificate days-to-expiry below which a TLS certificate check returns <c>warn</c> (default 30 days).</summary>
    public int CertWarnDays { get; set; } = 30;

    /// <summary>Certificate days-to-expiry below which a TLS certificate check returns <c>fail</c> (default 7 days).</summary>
    public int CertFailDays { get; set; } = 7;

    /// <summary>CRL hours-until-nextUpdate below which a CRL check returns <c>warn</c> (default 24 hours).</summary>
    public int CrlWarnHours { get; set; } = 24;

    /// <summary>ClickHouse disk usage percentage at or above which the disk check returns <c>warn</c> (default 80%).</summary>
    public double ClickHouseDiskWarnPercent { get; set; } = 80.0;

    /// <summary>ClickHouse disk usage percentage at or above which the disk check returns <c>fail</c> (default 90%).</summary>
    public double ClickHouseDiskFailPercent { get; set; } = 90.0;

    /// <summary>Bounded per-probe timeout in seconds for network/database/ledger checks (clamped 1..30, default 5s).</summary>
    public int ProbeTimeoutSeconds { get; set; } = 5;

    /// <summary>Bounded wait budget in milliseconds for the cached WORM ledger integrity verifier (clamped 100..30000, default 3000 ms).</summary>
    public int LedgerVerifyWaitMs { get; set; } = 3_000;

    /// <summary>Optional expected hostname for TLS SAN validation (overrides PublicBaseUrl / listening URL / local hostname).</summary>
    public string? ExpectedHostName { get; set; }

    /// <summary>Optional PEM CA bundle file path used to build chains for HTTPS or additional TLS certificates.</summary>
    public string? CustomCaBundlePath { get; set; }

    /// <summary>Optional extra certificate files to inspect alongside HTTPS and Syslog TLS certificates.</summary>
    public List<DiagnosticCertificateTarget> AdditionalCertificates { get; set; } = new();

    /// <summary>Optional CRL file paths or HTTP(S) URLs to verify alongside <c>Siem:Syslog:TlsClientCrlPath</c>.</summary>
    public List<string> CrlPathsOrUrls { get; set; } = new();

    /// <summary>
    /// Whether diagnostics checks OTLP HTTP log ingestion (<c>POST /v1/logs</c>) on the HTTP/HTTPS listener (default true).
    /// Only the check: the route stays mapped either way, so <c>false</c> reports OTLP as unverified, never as disabled.
    /// </summary>
    public bool OtlpEnabled { get; set; } = true;

    /// <summary>Optional dedicated OTLP port when OTLP is bound separately from the main HTTP/HTTPS port.</summary>
    public int? OtlpPort { get; set; }
}

/// <summary>An extra TLS certificate file to inspect during appliance self-diagnostics.</summary>
public sealed class DiagnosticCertificateTarget
{
    public string Name { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public string? KeyPath { get; set; }
    public string? Password { get; set; }
    public string? ExpectedHostName { get; set; }
    public string? CaBundlePath { get; set; }
}

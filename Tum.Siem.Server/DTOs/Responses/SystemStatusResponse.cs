// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Server.DTOs.Responses;

/// <summary>
/// Status report of the TUM-OpenSIEM Core engine.
/// </summary>
public sealed record SystemStatusResponse
{
    public string Engine { get; init; } = "TUM-OpenSIEM Sovereign Edition";
    public string Version { get; init; } = "2.0.0-PROD";
    public string Status { get; init; } = "Operational";
    public bool ChainIntact { get; init; }
    public string ControlPlaneBackend { get; init; } = "LocalJsonStorage";
    public bool ControlPlaneHealthy { get; init; } = true;
    public string LastTamperProofHash { get; init; } = string.Empty;
    public string GlobalMerkleRoot { get; init; } = string.Empty;
    public int ActiveSigmaRules { get; init; }
    public string? NtpSynchronizedWith { get; init; }

    /// <summary>Last measured offset of the NTP server's clock relative to this host, in milliseconds.</summary>
    public double? NtpOffsetMs { get; init; }

    public int? NtpStratum { get; init; }

    public DateTimeOffset? NtpCheckedAtUtc { get; init; }

    /// <summary>Why the clock is not reported as synchronized, if it is not.</summary>
    public string? NtpError { get; init; }
    public int WormRetentionDays { get; init; }

    /// <summary>Whether the console shows demo and lab tools (<c>Siem:EnableDemoTools</c>).</summary>
    public bool DemoToolsEnabled { get; init; }
    public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;
}

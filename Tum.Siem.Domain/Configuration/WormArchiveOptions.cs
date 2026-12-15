// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Strongly-typed configuration options for WORM cold archiving, retention purge archive guard,
/// and disaster-recovery restore-and-verify drills (<c>Siem:WormArchive</c>).
/// </summary>
public sealed class WormArchiveOptions
{
    public const string SectionName = "Siem:WormArchive";

    /// <summary>
    /// Enables the scheduled background archival worker aligned with the Gregorian UTC retention lifecycle.
    /// Off by default; manual admin API archiving works whenever <see cref="ArchiveDirectory"/> is configured.
    /// </summary>
    public bool Enabled { get; set; } = false;

    /// <summary>
    /// Local filesystem or mounted NFS / S3-gateway root directory where cold archive bundles are written.
    /// Must be separate from <see cref="SiemServerOptions.StorageDirectory"/>.
    /// </summary>
    public string? ArchiveDirectory { get; set; }

    /// <summary>
    /// Optional isolated staging root directory for API-triggered DR drills.
    /// When omitted, defaults to <c>.dr-drills</c> under <see cref="ArchiveDirectory"/> (never inside any archive bundle
    /// and never inside the live ledger directory).
    /// </summary>
    public string? DrDrillRootDirectory { get; set; }

    /// <summary>
    /// Minimum Gregorian UTC calendar age (in days) before a completed, sealed ledger segment is eligible for archiving.
    /// Default: 30 days. Set to 0 to archive any completed prior-day segment (<c>segmentDate &lt; todayUtc</c>).
    /// </summary>
    public int ArchiveAfterDays { get; set; } = 30;

    /// <summary>
    /// Polling interval (minutes) for the background archival worker (clamped to 1..1440, default 60).
    /// </summary>
    public int CheckIntervalMinutes { get; set; } = 60;

    /// <summary>
    /// When true, retention purge refuses (fails closed) to delete any expired segment that has not been
    /// verified-archived in <see cref="ArchiveDirectory"/>. Default is false to preserve existing behavior.
    /// </summary>
    public bool RequireArchiveBeforePurge { get; set; } = false;

    /// <summary>
    /// When true alongside <see cref="Enabled"/>, runs expired-segment retention purge after each background archive
    /// sweep (honoring <see cref="RequireArchiveBeforePurge"/> and <c>IRetentionFreezePolicy</c>). Default false.
    /// </summary>
    public bool AutoPurgeExpiredSegments { get; set; } = false;

    /// <summary>
    /// When true, DR drills require archive manifests to carry a valid ECDSA signature from the configured
    /// custody key or one of <see cref="TrustedManifestPublicKeysSpkiBase64"/>. Default false preserves
    /// compatibility with unsigned manifests while still rejecting signatures from untrusted keys when a
    /// custody key is configured.
    /// </summary>
    public bool RequireSignedManifests { get; set; } = false;

    /// <summary>
    /// Optional additional trusted custody public keys (base64-encoded SubjectPublicKeyInfo DER) accepted
    /// alongside the active <c>IKeyCustody</c> key during DR drill manifest signature verification.
    /// </summary>
    public List<string> TrustedManifestPublicKeysSpkiBase64 { get; set; } = new();

    /// <summary>
    /// Optional S3-compatible WORM cold archive target configuration (<c>Siem:WormArchive:S3</c>) for AWS S3
    /// (with Object Lock) or on-premises LAN MinIO/Garage. When configured, takes precedence over
    /// <see cref="ArchiveDirectory"/>.
    /// </summary>
    public S3WormArchiveOptions? S3 { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(ArchiveDirectory) || (S3 != null && S3.IsConfigured);

    public void Validate()
    {
        if (ArchiveAfterDays < 0 || ArchiveAfterDays > 36500)
        {
            throw new ArgumentOutOfRangeException(nameof(ArchiveAfterDays), ArchiveAfterDays,
                "Siem:WormArchive:ArchiveAfterDays must be between 0 and 36500.");
        }

        if (CheckIntervalMinutes < 1 || CheckIntervalMinutes > 1440)
        {
            throw new ArgumentOutOfRangeException(nameof(CheckIntervalMinutes), CheckIntervalMinutes,
                "Siem:WormArchive:CheckIntervalMinutes must be between 1 and 1440.");
        }

        if (S3 != null && S3.IsConfigured)
        {
            S3.Validate();
        }
    }
}

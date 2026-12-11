// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Application.Contracts.Audit;

/// <summary>
/// Summary of an archived WORM ledger bundle stored in the cold archive target.
/// </summary>
public sealed class WormArchiveSummaryDto
{
    public string ArchiveId { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public string TenantId { get; set; } = "default";
    public string ArchiveToolVersion { get; set; } = string.Empty;
    public string HashMode { get; set; } = "sha256";
    public int SegmentCount { get; set; }
    public long TotalRecordCount { get; set; }
    public long FirstRecordSeq { get; set; }
    public long LastRecordSeq { get; set; }
    public DateTimeOffset? FirstRecordTimestampUtc { get; set; }
    public DateTimeOffset? LastRecordTimestampUtc { get; set; }
    public string ChainHeadHash { get; set; } = string.Empty;
    public string MerkleRoot { get; set; } = string.Empty;
    public string ManifestSha256 { get; set; } = string.Empty;
    public bool IsSigned { get; set; }
}

/// <summary>
/// Operational status snapshot of the WORM cold archive subsystem for the current tenant.
/// </summary>
public sealed class WormArchiveStatusResult
{
    public bool BackgroundWorkerEnabled { get; set; }
    public bool ArchiveTargetConfigured { get; set; }
    public string TargetKind { get; set; } = "directory";
    public int ArchiveAfterDays { get; set; }
    public int WormRetentionDays { get; set; }
    public bool RequireArchiveBeforePurge { get; set; }
    public string TenantId { get; set; } = "default";
    public int ArchiveCount { get; set; }
    public string? LatestArchiveId { get; set; }
    public DateTimeOffset? LatestArchiveCreatedAtUtc { get; set; }
    public List<WormArchiveSummaryDto> RecentArchives { get; set; } = new();
}

/// <summary>
/// Request payload for manually triggering a WORM cold archive run.
/// </summary>
public sealed class TriggerWormArchiveRequest
{
    /// <summary>Optional override for minimum segment age in days (0..36500); defaults to configured <c>ArchiveAfterDays</c>.</summary>
    public int? ArchiveAfterDays { get; set; }

    /// <summary>When true, creates a fresh archive snapshot even for segments already present in an earlier archive.</summary>
    public bool IncludeAlreadyArchived { get; set; }
}

/// <summary>
/// Request payload for triggering an isolated disaster-recovery restore-and-verify drill.
/// </summary>
public sealed class RunWormDrDrillRequest
{
    /// <summary>Identifier of an existing archive bundle (strictly validated; path traversal rejected).</summary>
    public string ArchiveId { get; set; } = string.Empty;

    /// <summary>When false (default), deletes the temporary restored segment copies after verification while keeping the signed report.</summary>
    public bool KeepRestoredFiles { get; set; }
}

/// <summary>
/// Request payload for executing a retention-lifecycle expired segment purge.
/// </summary>
public sealed class RunWormRetentionPurgeRequest
{
    /// <summary>When true (default), evaluates retention, freeze holds, and archive-before-purge guards without deleting files.</summary>
    public bool DryRun { get; set; } = true;
}

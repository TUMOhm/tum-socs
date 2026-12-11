// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>
/// Canonical decoder logsource contract values exposed alongside external rule validation reports.
/// </summary>
public sealed record SigmaKnownLogsourceContractDto
{
    public IReadOnlyList<string> Products { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Services { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Categories { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Non-fatal compatibility or provenance warning recorded for a loaded external Sigma rule.
/// </summary>
public sealed record SigmaRuleCompatibilityWarningDto
{
    public string Code { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;
}

/// <summary>
/// Per-rule compatibility outcome produced during external rule folder scan, reload, or upload/import.
/// </summary>
public sealed record SigmaExternalRuleReportItemDto
{
    public string SourceFile { get; init; } = string.Empty;
    public string RuleId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string? Author { get; init; }
    public string? License { get; init; }
    public string? LogSourceProduct { get; init; }
    public string? LogSourceService { get; init; }
    public string? LogSourceCategory { get; init; }
    public string Bucket { get; init; } = "global";

    /// <summary>One of <c>loaded</c>, <c>loaded-with-warnings</c>, or <c>skipped</c>.</summary>
    public string Status { get; init; } = "skipped";

    public string? SkipCode { get; init; }
    public string? SkipReason { get; init; }
    public IReadOnlyList<SigmaRuleCompatibilityWarningDto> Warnings { get; init; } = Array.Empty<SigmaRuleCompatibilityWarningDto>();
}

/// <summary>
/// Aggregated compatibility and bucket-placement report for runtime external Sigma rule loading.
/// </summary>
public sealed record SigmaExternalLoadReport
{
    public bool HasRun { get; init; }

    /// <summary>Trigger origin: <c>startup</c>, <c>reload</c>, <c>import</c>, or <c>none</c>.</summary>
    public string Trigger { get; init; } = "none";

    public DateTimeOffset? LoadedAtUtc { get; init; }
    public string? ExternalDirectory { get; init; }
    public int TotalEvaluated { get; init; }
    public int LoadedCount { get; init; }
    public int LoadedWithWarningsCount { get; init; }
    public int SkippedCount { get; init; }
    public int ActiveRuleCount { get; init; }
    public int TotalRuleCount { get; init; }
    public IReadOnlyDictionary<string, int> BucketCounts { get; init; } = new Dictionary<string, int>();
    public SigmaKnownLogsourceContractDto KnownLogsource { get; init; } = new();
    public IReadOnlyList<SigmaExternalRuleReportItemDto> Rules { get; init; } = Array.Empty<SigmaExternalRuleReportItemDto>();
}

/// <summary>
/// Read-only logsource health of the loaded Sigma rules: values no decoder or alias covers, allowlisted alias
/// suggestions, and the rules the last load rejected as incompatible. Informational: reading it changes nothing.
/// </summary>
public sealed record SigmaLogsourceHealthResponse
{
    public Tum.Trust.Security.Core.Models.Sigma.SigmaUnmappedLogsourceReport Unmapped { get; init; } = new();

    /// <summary>Rules the most recent startup scan, reload or import rejected (quarantined as incompatible).</summary>
    public int QuarantinedRuleCount { get; init; }

    /// <summary>True when an unmapped value or a quarantined rule exists; the UI shows its alert banner then.</summary>
    public bool HasIssues { get; init; }
}

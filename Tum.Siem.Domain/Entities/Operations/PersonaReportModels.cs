// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>Risk-appetite traffic light for one executive KPI.</summary>
public static class ReportStatus
{
    public const string Green = "green";
    public const string Amber = "amber";
    public const string Red = "red";
}

/// <summary>One board-level indicator, in plain language, with its traffic light and trend.</summary>
public sealed record ReportKpiDto
{
    public string Key { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public double Value { get; init; }
    public string Display { get; init; } = string.Empty;
    public string Status { get; init; } = ReportStatus.Green;

    /// <summary>The same measure for the previous period of equal length (null when it can't be measured historically).</summary>
    public double? PreviousValue { get; init; }

    /// <summary>Change vs the previous period in percent (null without a comparable previous value).</summary>
    public double? TrendPercent { get; init; }

    /// <summary>One plain sentence: what this means for the business.</summary>
    public string Meaning { get; init; } = string.Empty;
}

public sealed record ExecutiveReportDto
{
    public string Headline { get; init; } = string.Empty;
    public IReadOnlyList<ReportKpiDto> Kpis { get; init; } = Array.Empty<ReportKpiDto>();

    /// <summary>The one-page brief: plain sentences, no SOC jargon.</summary>
    public IReadOnlyList<string> Brief { get; init; } = Array.Empty<string>();

    /// <summary>The decisions or asks for leadership (derived from red/amber indicators).</summary>
    public IReadOnlyList<string> DecisionsRequired { get; init; } = Array.Empty<string>();
}

/// <summary>An asset seen through its business service, with what IT must do and by when.</summary>
public sealed record AssetImpactDto
{
    public string Hostname { get; init; } = string.Empty;
    public string BusinessArea { get; init; } = string.Empty;
    public string BusinessImpact { get; init; } = string.Empty;
    public int UrgentFixes { get; init; }
    public bool Overdue { get; init; }
    public DateOnly? EarliestDeadline { get; init; }
    public IReadOnlyList<string> Checklist { get; init; } = Array.Empty<string>();
}

public sealed record ItOpsReportDto
{
    public IReadOnlyList<AssetImpactDto> Assets { get; init; } = Array.Empty<AssetImpactDto>();
}

/// <summary>A serious event with its raw detection evidence and its WORM proof.</summary>
public sealed record TechnicalFindingDto
{
    public string LogId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string EventName { get; init; } = string.Empty;
    public string Severity { get; init; } = string.Empty;
    public string ClientIp { get; init; } = string.Empty;
    public IReadOnlyList<string> SigmaRuleIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public string TamperProofHash { get; init; } = string.Empty;
    public string PreviousEntryHash { get; init; } = string.Empty;
}

public sealed record TechnicalAppendixDto
{
    /// <summary>Ledger entries the report was computed from (the storage's recent-entry window).</summary>
    public int EntriesSampled { get; init; }
    public DateTimeOffset? OldestSampledUtc { get; init; }

    /// <summary>False when the sample doesn't reach back over the previous period: trends are then withheld.</summary>
    public bool SampleCoversBothPeriods { get; init; }
    public bool LedgerChainIntact { get; init; }
    public int EventsInWindow { get; init; }
    public IReadOnlyList<TechnicalFindingDto> Findings { get; init; } = Array.Empty<TechnicalFindingDto>();
}

/// <summary>Executive, IT Ops and SOC/auditor layouts of the same underlying telemetry and evidence.</summary>
public sealed record PersonaReportResponse
{
    public DateTimeOffset GeneratedAtUtc { get; init; }
    public int WindowDays { get; init; }
    public ExecutiveReportDto Executive { get; init; } = new();
    public ItOpsReportDto ItOps { get; init; } = new();
    public TechnicalAppendixDto Technical { get; init; } = new();
}

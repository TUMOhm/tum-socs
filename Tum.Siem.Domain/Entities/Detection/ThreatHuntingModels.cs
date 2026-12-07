// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Detection;

// ============================================================================
// Wave B.1: Threat Hunting Dashboard + Timeline Histogram + Correlated Alerts
// ============================================================================

public sealed record ThreatTimelineBucketDto
{
    public string BucketLabel { get; init; } = string.Empty;
    public DateTimeOffset BucketStartUtc { get; init; }
    public int TotalCount { get; init; }
    public int CriticalCount { get; init; }
    public int HighCount { get; init; }
    public int MediumLowCount { get; init; }
}

public sealed record ThreatBucketStatDto
{
    public string Key { get; init; } = string.Empty;
    public int Count { get; init; }
    public string? HighestSeverity { get; init; }
}

public sealed record ThreatHuntingAlertItemDto
{
    public string LogId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string ApplicationName { get; init; } = string.Empty;
    public string ClientIp { get; init; } = string.Empty;
    public string EventName { get; init; } = string.Empty;
    public string Severity { get; init; } = "Information";
    public string Category { get; init; } = string.Empty;
    public string RequestPath { get; init; } = string.Empty;
    public string PayloadSanitized { get; init; } = string.Empty;
    public IReadOnlyList<string> MatchedRuleIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> MatchedRuleTitles { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> SecurityThreats { get; init; } = Array.Empty<string>();
}

public sealed record ThreatHuntingSummaryResponse
{
    public int TotalEventsAnalyzed { get; init; }
    public int TotalMatchedAlerts { get; init; }
    public int CriticalCount { get; init; }
    public int HighCount { get; init; }
    public int MediumCount { get; init; }
    public int LowCount { get; init; }
    public IReadOnlyList<ThreatTimelineBucketDto> Timeline { get; init; } = Array.Empty<ThreatTimelineBucketDto>();
    public IReadOnlyList<ThreatBucketStatDto> TopRules { get; init; } = Array.Empty<ThreatBucketStatDto>();
    public IReadOnlyList<ThreatBucketStatDto> TopAgents { get; init; } = Array.Empty<ThreatBucketStatDto>();
    public IReadOnlyList<ThreatBucketStatDto> TopMitreTechniques { get; init; } = Array.Empty<ThreatBucketStatDto>();
    public IReadOnlyList<ThreatHuntingAlertItemDto> Alerts { get; init; } = Array.Empty<ThreatHuntingAlertItemDto>();
}

// ============================================================================
// Wave B.2: MITRE ATT&CK Matrix (14 Enterprise Tactics x Sigma Rules x Alerts)
// ============================================================================

public sealed record MitreRuleMappingDto
{
    public string RuleId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Level { get; init; } = "medium";
    public bool Enabled { get; init; }
}

public sealed record MitreTechniqueCellDto
{
    public string TechniqueId { get; init; } = string.Empty;
    public string TechniqueName { get; init; } = string.Empty;
    public string TacticId { get; init; } = string.Empty;
    public string TacticName { get; init; } = string.Empty;
    public int RuleCount { get; init; }
    public int EnabledRuleCount { get; init; }
    public int AlertHitCount { get; init; }
    public IReadOnlyList<MitreRuleMappingDto> Rules { get; init; } = Array.Empty<MitreRuleMappingDto>();
}

public sealed record MitreTacticColumnDto
{
    public string TacticId { get; init; } = string.Empty;
    public string TacticKey { get; init; } = string.Empty;
    public string TacticName { get; init; } = string.Empty;
    public int TotalRules { get; init; }
    public int TotalAlertHits { get; init; }
    public IReadOnlyList<MitreTechniqueCellDto> Techniques { get; init; } = Array.Empty<MitreTechniqueCellDto>();
}

public sealed record MitreMatrixResponse
{
    /// <summary>The hit window asked for, or null for every scanned entry.</summary>
    public int? WindowHours { get; init; }

    /// <summary>Ledger entries evaluated for hits (the newest ones, within the window).</summary>
    public int EntriesScanned { get; init; }

    public int TotalRulesMapped { get; init; }
    public int DistinctTechniquesCovered { get; init; }
    public int TacticsCovered { get; init; }
    public int TotalObservedHits { get; init; }
    public IReadOnlyList<MitreTacticColumnDto> Tactics { get; init; } = Array.Empty<MitreTacticColumnDto>();
}

/// <summary>One recent event that matched a rule mapped to a technique (MITRE drill-down).</summary>
public sealed record MitreTechniqueHitDto
{
    public string LogId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string EventName { get; init; } = string.Empty;
    public string ClientIp { get; init; } = string.Empty;
    public string Severity { get; init; } = string.Empty;
    public string RuleId { get; init; } = string.Empty;
    public string RuleTitle { get; init; } = string.Empty;
}

// ============================================================================
// Wave B.3: Malware, Rootcheck & Suspicious Process Anomaly Detection
// ============================================================================

public sealed record MalwareDetectionFindingDto
{
    public string FindingId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string Hostname { get; init; } = string.Empty;
    public string Source { get; init; } = "SigmaMalware"; // SigmaMalware | ProcessAnomaly | PassiveEbpfSensor
    public string Indicator { get; init; } = string.Empty;
    public string Severity { get; init; } = "High";
    public string Description { get; init; } = string.Empty;
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
}

public sealed record MalwareDetectionSummaryResponse
{
    public int TotalDetections { get; init; }
    public int SigmaMalwareHits { get; init; }
    public int ProcessAnomalyHits { get; init; }
    public int EbpfTamperHits { get; init; }
    public int AgentsEvaluated { get; init; }
    public int EvaluatedProcessCount { get; init; }
    public IReadOnlyList<ThreatBucketStatDto> TopTriggeredIndicators { get; init; } = Array.Empty<ThreatBucketStatDto>();
    public IReadOnlyList<MalwareDetectionFindingDto> Findings { get; init; } = Array.Empty<MalwareDetectionFindingDto>();
}

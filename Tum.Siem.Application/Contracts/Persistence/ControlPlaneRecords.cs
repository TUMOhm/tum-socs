// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Contracts.Persistence;

public sealed record ControlPlaneUserRecord
{
    public string Username { get; init; } = string.Empty;
    public byte[] Salt { get; init; } = Array.Empty<byte>();
    public byte[] PasswordHash { get; init; } = Array.Empty<byte>();
    public string FullName { get; init; } = string.Empty;
    public string Role { get; init; } = AdminUserRoles.SocAnalyst;
    public string Department { get; init; } = string.Empty;
    public string TenantId { get; init; } = TenantIds.Default;
    public bool IsActive { get; init; } = true;
    public IReadOnlyList<string> Permissions { get; init; } = Array.Empty<string>();
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record ControlPlaneRevokedTokenRecord
{
    public string Jti { get; init; } = string.Empty;
    public string Username { get; init; } = string.Empty;
    public DateTimeOffset RevokedAtUtc { get; init; }
    public DateTimeOffset ExpiresAtUtc { get; init; }
}

public sealed record ControlPlaneSettingRecord
{
    public string SettingKey { get; init; } = string.Empty;
    public string SettingValueJson { get; init; } = "{}";
    public string? UpdatedBy { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record ControlPlaneAiConfigRecord
{
    public string ConfigId { get; init; } = "default";
    public bool Enabled { get; init; }
    public string Provider { get; init; } = AiProviders.Ollama;
    public string BaseUrl { get; init; } = "http://localhost:11434";
    public string ModelName { get; init; } = string.Empty;
    public string? ApiKey { get; init; }
    public int TimeoutSeconds { get; init; } = 60;
    public double Temperature { get; init; } = 0.2;
    public int MaxTokens { get; init; } = 1500;
    public string? UpdatedBy { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
    public bool PseudonymizeIdentifiers { get; init; } = true;
    public string? CrossBorderBasis { get; init; }
    public string? CrossBorderAttestedBy { get; init; }
    public DateTimeOffset? CrossBorderAttestedAtUtc { get; init; }
}

public sealed record ControlPlaneAiHistoryRecord
{
    public Guid AnalysisId { get; init; } = Guid.NewGuid();
    public string RequestedBy { get; init; } = "system";
    public string Mode { get; init; } = "batch";
    public string? TargetLogId { get; init; }
    public string Provider { get; init; } = string.Empty;
    public string ModelName { get; init; } = string.Empty;
    public bool IsLocalEndpoint { get; init; }
    public string? AttackClassification { get; init; }
    public string? SeverityAssessment { get; init; }
    public string? Confidence { get; init; }
    public string Summary { get; init; } = string.Empty;
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> RecommendedActions { get; init; } = Array.Empty<string>();
    public string? SuggestedRuleYaml { get; init; }
    public double LatencyMs { get; init; }
    public DateTimeOffset AnalyzedAtUtc { get; init; }
}

public sealed record ControlPlaneAlertChannelRecord
{
    public string ChannelId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string ChannelType { get; init; } = AlertChannelTypes.Webhook;
    public string EndpointUrl { get; init; } = string.Empty;
    public bool Enabled { get; init; } = true;
    public int MinRiskScore { get; init; } = 70;
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
    public DateTimeOffset? LastTestedAtUtc { get; init; }
    public bool? LastTestSucceeded { get; init; }
}

public sealed record ControlPlaneAgentRecord
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string? IpAddress { get; init; }
    public string OsPlatform { get; init; } = "linux";
    public string? OsVersion { get; init; }
    public string AgentGroup { get; init; } = "default";
    public string Status { get; init; } = AgentStatusValues.Pending;
    public byte[] TokenHash { get; init; } = Array.Empty<byte>();
    public double? CpuUsagePercent { get; init; }
    public double? MemoryUsagePercent { get; init; }
    public double? DiskUsagePercent { get; init; }
    public int? InstalledPackagesCount { get; init; }
    public DateTimeOffset? LastHeartbeatUtc { get; init; }
    public DateTimeOffset EnrolledAtUtc { get; init; }
    public string TenantId { get; init; } = TenantIds.Default;
}

public sealed record ControlPlaneIncidentRecord
{
    public string IncidentId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Severity { get; init; } = "Medium";
    public string Status { get; init; } = "open";
    public string? Category { get; init; }
    public string Description { get; init; } = string.Empty;
    public string? AssignedTo { get; init; }
    public string? AssignedTier { get; init; }
    public string CreatedBy { get; init; } = "system";
    public string? SourceIp { get; init; }
    public string? ResolutionReasonCode { get; init; }
    public DateTimeOffset? AcknowledgedAtUtc { get; init; }
    public DateTimeOffset? ResolvedAtUtc { get; init; }
    public string? ResolvedBy { get; init; }
    public bool SlaBreachEscalated { get; init; }
    public DateTimeOffset? SlaBreachEscalatedAtUtc { get; init; }
    public DateTimeOffset? SlaBreachNotifiedAtUtc { get; init; }
    public IReadOnlyList<string> RelatedLogIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public IReadOnlyList<IncidentNoteDto> Notes { get; init; } = Array.Empty<IncidentNoteDto>();
    public IReadOnlyList<IncidentAssignmentAuditDto> AssignmentHistory { get; init; } = Array.Empty<IncidentAssignmentAuditDto>();
    public IReadOnlyList<IncidentTransitionAuditDto> TransitionHistory { get; init; } = Array.Empty<IncidentTransitionAuditDto>();
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

/// <summary>
/// The pending SLA breach steps of a claimed incident. <paramref name="ClaimedAtUtc"/> identifies this claim (null for
/// single-writer stores) so only its holder can release it.
/// </summary>
public sealed record IncidentSlaBreachClaim(bool Escalated, bool Notified, DateTimeOffset? ClaimedAtUtc = null);

/// <summary>The SLA breach steps a store has recorded for one incident: when it was escalated and when it was notified.</summary>
public sealed record IncidentSlaBreachProgress(DateTimeOffset? EscalatedAtUtc, DateTimeOffset? NotifiedAtUtc);

public sealed class ControlPlaneReportTemplateRecord
{
    public string TemplateId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Audience { get; set; } = ReportAudiences.Executive;
    public string FontPreset { get; set; } = ReportFontPresets.Sarabun;
    public int WindowDays { get; set; } = 30;
    public string DocumentJson { get; set; } = "{}";
    public bool IsBuiltIn { get; set; }
    public string CreatedBy { get; set; } = "system";
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}

public sealed class ControlPlaneReportScheduleRecord
{
    public string ScheduleId { get; set; } = string.Empty;
    public string TemplateId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Frequency { get; set; } = ReportScheduleFrequencies.Weekly;
    public int? DayOfWeek { get; set; }
    public int? DayOfMonth { get; set; }
    public int HourUtc { get; set; } = 8;
    public int MinuteUtc { get; set; }
    public bool Enabled { get; set; } = true;
    public string DeliveryChannel { get; set; } = ReportDeliveryChannels.Email;
    public List<string> EmailRecipients { get; set; } = new();
    public string? S3Prefix { get; set; }
    public DateTimeOffset? LastRunAtUtc { get; set; }
    public DateTimeOffset? NextRunAtUtc { get; set; }
    public string? LastStatus { get; set; }
    public string CreatedBy { get; set; } = "system";
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}

public sealed class ControlPlaneReportDeliveryRunRecord
{
    public string RunId { get; set; } = string.Empty;
    public string ScheduleId { get; set; } = string.Empty;
    public string TemplateId { get; set; } = string.Empty;
    public string DeliveryChannel { get; set; } = ReportDeliveryChannels.Email;
    public string Status { get; set; } = ReportDeliveryStatuses.Skipped;
    public string Summary { get; set; } = string.Empty;
    public string? ArtifactLocation { get; set; }
    public string TriggeredBy { get; set; } = "system";
    public DateTimeOffset ExecutedAtUtc { get; set; }
}

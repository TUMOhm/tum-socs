// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>
/// Boot-time hard caps enforced on runtime Sigma logsource routing and evaluation threshold edits.
/// </summary>
public sealed class SigmaEngineConfigLimitsDto
{
    public int MaxLogsourceAliases { get; set; }
    public int MaxGlobalBucketProducts { get; set; }
    public int MaxLogsourceValueLength { get; set; }
    public int MaxHybridLinearThreshold { get; set; } = SigmaEngineOptions.MaxHybridLinearThreshold;
    public int MaxGlobalBucketWarningThreshold { get; set; } = SigmaEngineOptions.MaxGlobalBucketWarningThreshold;
}

/// <summary>
/// Current runtime Sigma engine logsource routing configuration, evaluation mode, bucket health stats,
/// active hard caps, and provenance metadata.
/// </summary>
public sealed class SigmaEngineConfigResponse
{
    public string Mode { get; set; } = nameof(SigmaEvaluationMode.Hybrid);
    public bool ForceAuditLinear { get; set; }
    public string EffectiveMode { get; set; } = nameof(SigmaEvaluationMode.Hybrid);
    public int HybridLinearThreshold { get; set; } = SigmaEngineOptions.DefaultHybridLinearThreshold;
    public int GlobalBucketWarningThreshold { get; set; } = SigmaEngineOptions.DefaultGlobalBucketWarningThreshold;
    public Dictionary<string, string> LogsourceAliases { get; set; } = new();
    public List<string> GlobalBucketProducts { get; set; } = new();
    public List<string> BuiltInGlobalBucketProducts { get; set; } = new();
    public SigmaEngineConfigLimitsDto Limits { get; set; } = new();
    public SigmaBucketStats BucketStats { get; set; } = new();
    public string Source { get; set; } = "defaults";
    public DateTimeOffset? UpdatedAtUtc { get; set; }
    public string? UpdatedBy { get; set; }
}

/// <summary>
/// Administrator request to update the runtime Sigma logsource alias map, extra global-bucket products,
/// and/or evaluation mode &amp; threshold settings.
/// </summary>
public sealed class UpdateSigmaEngineConfigRequest
{
    public string? Mode { get; set; }
    public bool? ForceAuditLinear { get; set; }
    public int? HybridLinearThreshold { get; set; }
    public int? GlobalBucketWarningThreshold { get; set; }
    public Dictionary<string, string>? LogsourceAliases { get; set; }

    /// <summary>
    /// One alias added to (or replacing its key in) the alias map as it stands when the update is applied, so a
    /// 1-click fix never drops an alias another administrator saved meanwhile. Merged into
    /// <see cref="LogsourceAliases"/> when both are sent, exactly as the dry-run preview does.
    /// </summary>
    public SigmaAliasPatchDto? AddAlias { get; set; }

    public List<string>? GlobalBucketProducts { get; set; }
}

/// <summary>
/// Portable JSON export format for runtime Sigma logsource routing and evaluation settings.
/// </summary>
public sealed class SigmaEngineConfigExportDto
{
    public int SchemaVersion { get; set; } = 1;
    public DateTimeOffset ExportedAtUtc { get; set; }
    public string Mode { get; set; } = nameof(SigmaEvaluationMode.Hybrid);
    public bool ForceAuditLinear { get; set; }
    public int HybridLinearThreshold { get; set; } = SigmaEngineOptions.DefaultHybridLinearThreshold;
    public int GlobalBucketWarningThreshold { get; set; } = SigmaEngineOptions.DefaultGlobalBucketWarningThreshold;
    public Dictionary<string, string> LogsourceAliases { get; set; } = new();
    public List<string> GlobalBucketProducts { get; set; } = new();
}

/// <summary>
/// Validated JSON import payload for runtime Sigma logsource routing configuration (all-or-nothing).
/// Mode and threshold fields are optional for backwards compatibility with v1 exports.
/// </summary>
public sealed class ImportSigmaEngineConfigRequest
{
    public int? SchemaVersion { get; set; }
    public string? Mode { get; set; }
    public bool? ForceAuditLinear { get; set; }
    public int? HybridLinearThreshold { get; set; }
    public int? GlobalBucketWarningThreshold { get; set; }
    public Dictionary<string, string>? LogsourceAliases { get; set; }
    public List<string>? GlobalBucketProducts { get; set; }
}

/// <summary>
/// Result of an applied runtime Sigma engine configuration update or import, including its audit summary.
/// </summary>
public sealed class SigmaEngineConfigUpdateResult
{
    public SigmaEngineConfigResponse Config { get; set; } = new();
    public string AuditSummary { get; set; } = string.Empty;
}

/// <summary>
/// Single 1-hop alias patch entry used by dry-run impact preview (e.g., 1-click alias fix).
/// </summary>
public sealed class SigmaAliasPatchDto
{
    public string From { get; set; } = string.Empty;
    public string To { get; set; } = string.Empty;
}

/// <summary>
/// Read-only dry-run impact preview request comparing current vs proposed Sigma routing/mode configuration
/// without persisting or mutating live engine snapshots.
/// </summary>
public sealed class SigmaEngineDryRunRequest
{
    public string? Mode { get; set; }
    public bool? ForceAuditLinear { get; set; }
    public int? HybridLinearThreshold { get; set; }
    public int? GlobalBucketWarningThreshold { get; set; }
    public Dictionary<string, string>? LogsourceAliases { get; set; }
    public List<string>? GlobalBucketProducts { get; set; }
    public SigmaAliasPatchDto? AddAlias { get; set; }
    public string? RawLog { get; set; }
    public string? SourceHint { get; set; }
    public string? EventId { get; set; }
}

/// <summary>
/// Read-only dry-run impact preview response showing before/after bucket counts, deltas, and optional
/// single-event rule match diff without persisting any state.
/// </summary>
public sealed class SigmaEngineDryRunResponse
{
    public SigmaBucketStats Before { get; set; } = new();
    public SigmaBucketStats After { get; set; } = new();
    public int GlobalBucketDelta { get; set; }
    public List<SigmaDryRunBucketDelta> BucketDeltas { get; set; } = new();
    public SigmaDryRunEventImpact? EventImpact { get; set; }
    public string EffectiveMode { get; set; } = nameof(SigmaEvaluationMode.Hybrid);
    public int EffectiveHybridLinearThreshold { get; set; }
    public int EffectiveGlobalBucketWarningThreshold { get; set; }
    public Dictionary<string, string> EffectiveLogsourceAliases { get; set; } = new();
    public List<string> EffectiveGlobalBucketProducts { get; set; } = new();
    public bool Truncated { get; set; }
    public string? TruncatedReason { get; set; }
    public bool Persisted { get; set; }
}

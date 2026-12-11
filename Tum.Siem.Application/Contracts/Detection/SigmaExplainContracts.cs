// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>
/// Request payload for the off-hot-path 4-stage Sigma "Test &amp; Explain" sandbox trace.
/// Provide either <see cref="RawLog"/> OR <see cref="EventId"/> (mutually exclusive), plus optional <see cref="RuleId"/> filter.
/// </summary>
public sealed class SigmaExplainRequest
{
    public string? RawLog { get; set; }
    public string? SourceHint { get; set; }
    public string? EventId { get; set; }
    public string? RuleId { get; set; }
    public int? MaxRules { get; set; }
    public int? TimeoutMs { get; set; }
}

/// <summary>
/// Stage 1 trace output: decoder / pack execution, extracted logsource tags, and PII-sanitized fields.
/// </summary>
public sealed class SigmaDecoderTraceStageDto
{
    public string InputKind { get; set; } = "raw_log";
    public string? EventId { get; set; }
    public bool Success { get; set; }
    public string DecoderName { get; set; } = string.Empty;
    public string Format { get; set; } = string.Empty;
    public List<string> AppliedDecoders { get; set; } = new();
    public string EventName { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public string? ApplicationName { get; set; }
    public string? ClientIp { get; set; }
    public string? RequestPath { get; set; }
    public string? HttpMethod { get; set; }
    public int? StatusCode { get; set; }
    public string? UserId { get; set; }
    public SigmaLogSourceTags LogSource { get; set; } = new();
    public Dictionary<string, string> ExtractedFields { get; set; } = new();
    public int PiiRedactedCount { get; set; }
    public string SanitizedPayloadPreview { get; set; } = string.Empty;
    public string? FailureReason { get; set; }
}

/// <summary>
/// Complete 4-stage Sigma sandbox trace response (never persisted to WORM storage and never on the ingestion hot path).
/// </summary>
public sealed class SigmaExplainResponse
{
    public SigmaDecoderTraceStageDto DecoderStage { get; set; } = new();
    public SigmaLogsourceTraceStage LogsourceStage { get; set; } = new();
    public SigmaBitmaskTraceStage BitmaskStage { get; set; } = new();
    public List<SigmaRuleEvaluationTrace> RuleTraces { get; set; } = new();
    public int MatchedRuleCount { get; set; }
    public int EvaluatedRuleCount { get; set; }
    public bool Truncated { get; set; }
    public string? TruncatedReason { get; set; }
    public long DurationMs { get; set; }
    public bool Persisted { get; set; }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;
using System.Text.Json.Serialization;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Dashboard;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;

namespace Tum.Trust.Security.Infrastructure.Serialization
{
    /// <summary>
    /// Source-generated, zero-reflection JSON serializer context fully compatible with .NET 8/10 Native AOT.
    /// Provides maximum throughput and eliminates runtime IL generation.
    /// </summary>
    [JsonSourceGenerationOptions(
        WriteIndented = false,
        GenerationMode = JsonSourceGenerationMode.Default,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
    [JsonSerializable(typeof(TumLogEntry))]
    [JsonSerializable(typeof(List<TumLogEntry>))]
    [JsonSerializable(typeof(Dictionary<StorageSinkType, string>))]
    [JsonSerializable(typeof(ClickHouseLogRow))]
    [JsonSerializable(typeof(Tum.Trust.Security.Infrastructure.Logging.LedgerPosition))]
    [JsonSerializable(typeof(TumAuditExportBundle))]
    [JsonSerializable(typeof(TamperProofReceipt))]
    [JsonSerializable(typeof(PiiDetectionResult))]
    [JsonSerializable(typeof(SecurityThreatAlert))]
    [JsonSerializable(typeof(OutboundLeakDetection))]
    [JsonSerializable(typeof(SigmaMatchResult))]
    [JsonSerializable(typeof(List<SigmaMatchResult>))]
    [JsonSerializable(typeof(RiskScoreResult))]
    [JsonSerializable(typeof(AlertNotification))]
    [JsonSerializable(typeof(DiscordWebhookPayload))]
    [JsonSerializable(typeof(SlackWebhookPayload))]
    [JsonSerializable(typeof(GenericAlertWebhookPayload))]
    [JsonSerializable(typeof(EventQueryRequest))]
    [JsonSerializable(typeof(EventQueryResult))]
    [JsonSerializable(typeof(AttackGraphData))]
    [JsonSerializable(typeof(AttackGraphNode))]
    [JsonSerializable(typeof(AttackGraphEdge))]
    [JsonSerializable(typeof(ThreatDashboardSummary))]
    [JsonSerializable(typeof(ComplianceAuditSummary))]
    [JsonSerializable(typeof(WormArchiveSegmentManifest))]
    [JsonSerializable(typeof(List<WormArchiveSegmentManifest>))]
    [JsonSerializable(typeof(WormArchiveManifest))]
    [JsonSerializable(typeof(WormArchiveRunResult))]
    [JsonSerializable(typeof(WormDrDrillFinding))]
    [JsonSerializable(typeof(List<WormDrDrillFinding>))]
    [JsonSerializable(typeof(WormDrDrillSegmentResult))]
    [JsonSerializable(typeof(List<WormDrDrillSegmentResult>))]
    [JsonSerializable(typeof(WormDrDrillReport))]
    [JsonSerializable(typeof(WormRetentionPurgeResult))]
    [JsonSerializable(typeof(WormRetentionAnchor))]
    [JsonSerializable(typeof(WormKeyBoundary))]
    public partial class TumLogJsonSerializerContext : JsonSerializerContext
    {
    }

    /// <summary>
    /// Source-generated JSON serializer context with indented formatting for compliance exports.
    /// </summary>
    [JsonSourceGenerationOptions(
        WriteIndented = true,
        GenerationMode = JsonSourceGenerationMode.Default,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
    [JsonSerializable(typeof(TumAuditExportBundle))]
    [JsonSerializable(typeof(TumLogEntry))]
    [JsonSerializable(typeof(List<TumLogEntry>))]
    [JsonSerializable(typeof(ComplianceAuditSummary))]
    [JsonSerializable(typeof(WormArchiveSegmentManifest))]
    [JsonSerializable(typeof(List<WormArchiveSegmentManifest>))]
    [JsonSerializable(typeof(WormArchiveManifest))]
    [JsonSerializable(typeof(WormArchiveRunResult))]
    [JsonSerializable(typeof(WormDrDrillFinding))]
    [JsonSerializable(typeof(List<WormDrDrillFinding>))]
    [JsonSerializable(typeof(WormDrDrillSegmentResult))]
    [JsonSerializable(typeof(List<WormDrDrillSegmentResult>))]
    [JsonSerializable(typeof(WormDrDrillReport))]
    [JsonSerializable(typeof(WormRetentionPurgeResult))]
    [JsonSerializable(typeof(WormRetentionAnchor))]
    public partial class TumLogIndentedJsonSerializerContext : JsonSerializerContext
    {
    }
}

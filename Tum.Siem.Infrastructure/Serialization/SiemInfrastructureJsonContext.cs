// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json.Serialization;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Operations;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Serialization;

/// <summary>
/// Source-generated JSON metadata for every type the infrastructure persists or sends (see <see cref="AotJson"/>).
/// Add a type here when a new <c>AotJson</c> call needs it; a missing one throws on first use.
/// </summary>
// Shared shapes
[JsonSerializable(typeof(Tum.Siem.Domain.Entities.Detection.HuntRunRecord))]
[JsonSerializable(typeof(List<Tum.Siem.Domain.Entities.Detection.OtBaseline>))]
[JsonSerializable(typeof(List<string>))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
[JsonSerializable(typeof(Dictionary<string, bool>))]
[JsonSerializable(typeof(Dictionary<string, DateTimeOffset>))]
[JsonSerializable(typeof(Dictionary<string, double>))]
[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(string[]))]
// Audit
[JsonSerializable(typeof(ReceiptLedgerEntry))]
[JsonSerializable(typeof(WebAuditEventRecord))]
[JsonSerializable(typeof(WormMirrorDeliveryStatus))]
[JsonSerializable(typeof(List<WebAuditEventRecord>))]
// Detection
[JsonSerializable(typeof(AlertDeduplicationService.PersistedTenantState))]
[JsonSerializable(typeof(AlertDeduplicationPolicyDto))]
[JsonSerializable(typeof(AlertSuppressionRuleDto))]
[JsonSerializable(typeof(List<AlertSuppressionRuleDto>))]
[JsonSerializable(typeof(AiThreatAnalyzerService.PersistedAiConfig))]
[JsonSerializable(typeof(List<AiThreatAnalyzerService.SanitizedTelemetryEvent>))]
[JsonSerializable(typeof(List<CanaryTokenDto>))]
[JsonSerializable(typeof(List<TumLogEntry>))]
[JsonSerializable(typeof(SigmaEngineConfigService.PersistedSigmaEngineConfig))]
[JsonSerializable(typeof(SigmaEngineConfigService.PendingSigmaEngineConfigEdit))]
// Endpoint
[JsonSerializable(typeof(List<AgentFleetService.PersistedAgentRecord>))]
[JsonSerializable(typeof(AgentFleetService.BootstrapAgentConfig))]
[JsonSerializable(typeof(EndpointDepthService.WizardAgentConfig))]
[JsonSerializable(typeof(Dictionary<string, AgentInventorySnapshotDto>))]
[JsonSerializable(typeof(Dictionary<string, AgentFimSnapshotDto>))]
[JsonSerializable(typeof(Dictionary<string, AgentGroupDto>))]
[JsonSerializable(typeof(Dictionary<string, AgentVulnerabilityScanResult>))]
[JsonSerializable(typeof(KevPrioritizerService.StoredCatalog))]
// Identity
[JsonSerializable(typeof(AuthService.PersistedUserRecord))]
[JsonSerializable(typeof(List<AuthService.PersistedUserRecord>))]
[JsonSerializable(typeof(List<AuthService.PersistedGroupRecord>))]
[JsonSerializable(typeof(List<AuthService.PersistedRevokedTokenRecord>))]
[JsonSerializable(typeof(AuthService.TokenPayload))]
[JsonSerializable(typeof(OidcFederationService.PersistedFederationConfig))]
[JsonSerializable(typeof(List<ReadOnlyApiKeyService.PersistedApiKeyRecord>))]
// Operations
[JsonSerializable(typeof(List<PersonalViewPresetService.PersistedPresetRecord>))]
[JsonSerializable(typeof(List<AlertChannelManagerService.PersistedAlertChannel>))]
[JsonSerializable(typeof(Dictionary<string, CloudConnectorsService.PersistedConnectorConfig>))]
[JsonSerializable(typeof(List<IncidentManagementService.PersistedIncidentRecord>))]
[JsonSerializable(typeof(IReadOnlyList<IncidentNoteDto>))]
[JsonSerializable(typeof(List<IncidentNoteDto>))]
[JsonSerializable(typeof(IReadOnlyList<IncidentAssignmentAuditDto>))]
[JsonSerializable(typeof(List<IncidentAssignmentAuditDto>))]
[JsonSerializable(typeof(IReadOnlyList<IncidentTransitionAuditDto>))]
[JsonSerializable(typeof(List<IncidentTransitionAuditDto>))]
[JsonSerializable(typeof(IncidentSlaConfigDto))]
[JsonSerializable(typeof(IncidentSlaTargetDto))]
[JsonSerializable(typeof(Dictionary<string, IncidentSlaTargetDto>))]
[JsonSerializable(typeof(SoarPlaybookDto))]
[JsonSerializable(typeof(List<SoarPlaybookDto>))]
[JsonSerializable(typeof(SoarPlaybookService.WebhookPayload))]
[JsonSerializable(typeof(SoarCallbackRequest))]
[JsonSerializable(typeof(TiptapDocumentAst))]
[JsonSerializable(typeof(ReportTemplateDto))]
[JsonSerializable(typeof(List<ReportTemplateDto>))]
[JsonSerializable(typeof(ReportScheduleDto))]
[JsonSerializable(typeof(List<ReportScheduleDto>))]
[JsonSerializable(typeof(ReportDeliveryRunDto))]
[JsonSerializable(typeof(List<ReportDeliveryRunDto>))]
[JsonSerializable(typeof(ReportsCenterOverviewDto))]
internal sealed partial class SiemInfrastructureJsonContext : JsonSerializerContext
{
}

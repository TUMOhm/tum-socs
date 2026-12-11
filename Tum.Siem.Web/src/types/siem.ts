// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

export interface SystemStatus {
  engine: string;
  version: string;
  status: string;
  chainIntact: boolean;
  controlPlaneBackend?: string;
  controlPlaneHealthy?: boolean;
  lastTamperProofHash: string;
  globalMerkleRoot: string;
  activeSigmaRules: number;
  ntpSynchronizedWith: string;
  wormRetentionDays: number;
  demoToolsEnabled?: boolean;
  timestampUtc: string;
}

export interface SelfMonitoringCondition {
  conditionKey: string;
  kind: string;
  category: string;
  tenantId: string;
  status: 'healthy' | 'firing' | 'unsupported' | 'error' | string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info' | string;
  title: string;
  detail: string;
  observedValue?: number | null;
  thresholdValue?: number | null;
  unit?: string | null;
  incidentId?: string | null;
  firstTriggeredAtUtc?: string | null;
  lastEvaluatedAtUtc?: string | null;
  lastResolvedAtUtc?: string | null;
  isPlatformScope: boolean;
}

export interface SilentAsset {
  assetId: string;
  assetType: 'agent' | 'log_source' | string;
  displayName: string;
  tenantId: string;
  lastSeenUtc?: string | null;
  silentMinutes?: number | null;
  thresholdMinutes: number;
  isExpectedConfigured: boolean;
  incidentId?: string | null;
  ipAddress?: string | null;
}

export interface SelfMonitoringThresholds {
  checkIntervalSeconds: number;
  cooldownSeconds: number;
  diskCriticalThresholdPercent: number;
  queueSaturationThresholdPercent: number;
  udpDropDeltaThreshold: number;
  queueDropDeltaThreshold: number;
  silentAgentThresholdMinutes: number;
  silentSourceThresholdMinutes: number;
  observedSourceLookbackDays: number;
}

export interface SelfMonitoringSnapshot {
  overallStatus: 'Healthy' | 'Warning' | 'Critical' | string;
  tenantId: string;
  lastEvaluatedAtUtc?: string | null;
  activeConditionCount: number;
  silentAgentCount: number;
  silentLogSourceCount: number;
  conditions: SelfMonitoringCondition[];
  silentAssets: SilentAsset[];
  thresholds: SelfMonitoringThresholds;
}

export interface ThreatDashboardSummary {
  totalEventsIngested: number;
  currentEventsPerSecond: number;
  criticalAlertsCount: number;
  highAlertsCount: number;
  mediumAlertsCount: number;
  lowAlertsCount: number;
  activeSigmaRulesCount: number;
  totalPiiRedacted: number;
  chainIntegrityVerified: boolean;
  globalMerkleRoot: string;
  topAttackerIps: Record<string, number>;
  topAttackedEndpoints: Record<string, number>;
  mitreTechniquesSummary: Record<string, number>;
  lastUpdatedUtc: string;
}

export interface AttackGraphNode {
  id: string;
  label: string;
  type: 'AttackerIp' | 'TargetAsset' | 'MitreTechnique' | 'Application' | string;
  riskLevel: 'Critical' | 'High' | 'Medium' | 'Low' | string;
  value: number;
}

export interface AttackGraphEdge {
  source: string;
  target: string;
  relation: string;
  severity: string;
  count: number;
}

export interface GeoPoint {
  label: string;
  latitude: number;
  longitude: number;
}

export interface AttackGraphNodeGeo {
  countryIso?: string | null;
  countryName?: string | null;
  province?: string | null;
  city?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  asn?: string | null;
  isPrivateIp: boolean;
}

export interface AttackGraphData {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  geoAvailable?: boolean;
  orgLocation?: GeoPoint | null;
  nodeGeo?: Record<string, AttackGraphNodeGeo>;
}

export interface PiiDetectionResult {
  piiType: string;
  matchedValueRedacted: string;
  confidenceScore: number;
}

export interface SecurityThreatAlert {
  threatType: string;
  description: string;
  severity: string;
  confidenceScore: number;
}

export interface TumLogEntry {
  logId: string;
  timestampUtc: string;
  eventName: string;
  category: number | string;
  severity: 'Trace' | 'Debug' | 'Information' | 'Warning' | 'Error' | 'Critical' | string;
  applicationName: string;
  environment: string;
  userId?: string;
  clientIp: string;
  requestPath?: string;
  httpMethod?: string;
  statusCode?: number;
  executionDurationMs: number;
  payloadSanitized: string;
  piiRedactedCount: number;
  redactedDetails: PiiDetectionResult[];
  securityThreats: SecurityThreatAlert[];
  tamperProofHash: string;
  previousEntryHash: string;
  merkleRoot: string;
  correlationId: string;
  standardAction?: string;
}

export interface EventQueryResult {
  queryExecuted: string;
  /** null when the store did not report how many rows it read. */
  totalScanned: number | null;
  totalMatched: number;
  executionDurationMs: number;
  items: TumLogEntry[];
  translatedSqlWhere: string;
  /** Which store answered: full history in ClickHouse, or only the recent in-memory window. */
  backend: 'ClickHouse' | 'InMemoryRecent';
}

export interface IngestLogResponse {
  logId: string;
  tamperProofHash: string;
  merkleRoot: string;
  piiRedacted: number;
  riskScore: number;
  severityBand: string;
  sigmaMatchesCount: number;
  timestampUtc: string;
}

export interface ComplianceAuditSummary {
  certificationId: string;
  standardName: string;
  computerCrimeActSec26Compliant: boolean;
  thaiPdpaCompliant: boolean;
  iso27001Compliant: boolean;
  ntpStratum1Synchronized: boolean;
  ntpServerHost: string;
  immutableWormChainHead: string;
  globalMerkleRoot: string;
  wormRetentionDaysEnforced: number;
  totalAuditedEvents: number;
  totalPiiRedactedElements: number;
  chainIntegrityCryptographicallyVerified: boolean;
  reportGeneratedUtc: string;
}

export interface SigmaRuleItem {
  id: string;
  title: string;
  description: string;
  status: string;
  level: string;
  enabled?: boolean;
  source?: 'standard' | 'custom' | 'external' | string;
  author?: string | null;
  license?: string | null;
  references?: string[];
  logSourceCategory?: string | null;
  logSourceProduct?: string | null;
  logSourceService?: string | null;
  tags: string[];
  mitreTechniques: string[];
  condition: string;
  selections: Record<string, Record<string, string[]>>;
  falsePositives: string[];
}

export interface SigmaRulesSummary {
  activeRuleCount: number;
  totalRuleCount?: number;
  rules: SigmaRuleItem[];
}

export interface RegisterSigmaRuleResult {
  message: string;
  ruleId: string;
  title: string;
}

export interface DeleteSigmaRuleResult {
  message: string;
  ruleId: string;
  activeRuleCount: number;
}

export interface SigmaRuleImportedItem {
  sourceFile: string;
  ruleId: string;
  title: string;
  level: string;
}

export interface SigmaRuleImportError {
  sourceFile: string;
  error: string;
}

export interface UploadSigmaRulesResult {
  importedCount: number;
  failedCount: number;
  activeRuleCount: number;
  imported: SigmaRuleImportedItem[];
  errors: SigmaRuleImportError[];
}

export interface SigmaKnownLogsourceContract {
  products: string[];
  services: string[];
  categories: string[];
}

export interface SigmaRuleCompatibilityWarning {
  code: string;
  message: string;
}

export interface SigmaExternalRuleReportItem {
  sourceFile: string;
  ruleId: string;
  title: string;
  author?: string | null;
  license?: string | null;
  logSourceProduct?: string | null;
  logSourceService?: string | null;
  logSourceCategory?: string | null;
  bucket: string;
  status: 'loaded' | 'loaded-with-warnings' | 'skipped' | string;
  skipCode?: string | null;
  skipReason?: string | null;
  warnings: SigmaRuleCompatibilityWarning[];
}

export interface SigmaExternalLoadReport {
  hasRun: boolean;
  trigger: 'startup' | 'reload' | 'import' | 'none' | string;
  loadedAtUtc?: string | null;
  externalDirectory?: string | null;
  totalEvaluated: number;
  loadedCount: number;
  loadedWithWarningsCount: number;
  skippedCount: number;
  activeRuleCount: number;
  totalRuleCount: number;
  bucketCounts: Record<string, number>;
  knownLogsource: SigmaKnownLogsourceContract;
  rules: SigmaExternalRuleReportItem[];
}

export type ArchitectureTier = 1 | 2 | 3;

export interface DeploymentConfig {
  tier: ArchitectureTier;
  domainName: string;
  httpPort: number;
  syslogUdpPort: number;
  syslogTcpPort: number;
  wormRetentionDays: number;
  clickHousePassword: string;
  clickHouseMemoryLimit: string;
  enableRedpandaQueue: boolean;
  enableSmartSamplingSurge: boolean;
  replicaCount: number;
  storageSizeGb: number;
  ntpServerHost: string;
}

export interface DeploymentFile {
  path: string;
  language: string;
  description: string;
  content: string;
}

export interface HardwareRecommendation {
  minCpu: string;
  minRam: string;
  storageType: string;
  networkBandwidth: string;
  maxSustainedEps: string;
  peakConcurrencyUsers: string;
}

export interface DeploymentBundle {
  tier: ArchitectureTier;
  tierName: string;
  targetScenario: string;
  hardware: HardwareRecommendation;
  files: DeploymentFile[];
  quickStartCommand: string;
  oneLineInstallScript: string;
}

export interface GovernorStats {
  currentEps: number;
  isSurgeActive: boolean;
  forceSurgeMode: boolean;
  surgeThresholdEps: number;
  benignSampleRate: number;
  totalProcessed: number;
  totalRetained: number;
  totalSampledOut: number;
  totalCriticalRetained: number;
  ingestionLoadReductionPercent: number;
}

export interface DiskMetrics {
  mountPoint: string;
  totalBytes: number;
  freeBytes: number;
  usagePercent: number;
  readIops: number;
  writeIops: number;
}

export interface HostNodeMetrics {
  nodeId: string;
  hostname: string;
  ipAddress: string;
  osDescription: string;
  cpuCoreCount: number;
  cpuUsagePercent: number;
  totalMemoryBytes: number;
  usedMemoryBytes: number;
  availableMemoryBytes: number;
  memoryUsagePercent: number;
  disks: DiskMetrics[];
  inboundKbps: number;
  outboundKbps: number;
  tcpEstablishedCount: number;
  tcpTimeWaitCount: number;
  tcpListenCount: number;
  status: 1 | 2 | 3 | 4; // 1: Healthy, 2: Warning, 3: Critical, 4: Offline
  lastHeartbeatUtc: string;
}

export interface CloudScaleRequest {
  provider: 1 | 2 | 3 | 4; // 1: K8s, 2: AWS, 3: Linux, 4: Local
  targetClusterOrHost: string;
  namespace: string;
  targetDeploymentName: string;
  desiredReplicas: number;
  instanceType: string;
  parameters?: Record<string, string>;
}

export interface CloudScaleResult {
  success: boolean;
  provider: number;
  targetName: string;
  previousReplicas: number;
  currentReplicas: number;
  message: string;
  executedAtUtc: string;
  providerAttribution: string;
}

export interface HostCommandRequest {
  nodeId: string;
  command: string;
  timeoutSeconds: number;
}

export interface HostCommandResult {
  success: boolean;
  nodeId: string;
  exitCode: number;
  standardOutput: string;
  standardError: string;
  executionDurationMs: number;
}

export type AiProviderType = 'ollama' | 'openai-compatible' | 'gemini' | 'anthropic';

export interface AiProviderConfig {
  enabled: boolean;
  provider: AiProviderType;
  baseUrl: string;
  model: string;
  hasApiKey: boolean;
  apiKeyMasked: string | null;
  timeoutSeconds: number;
  temperature: number;
  maxTokens: number;
  isConfigured: boolean;
  isLocalEndpoint: boolean;
  updatedAtUtc: string | null;
}

export interface UpdateAiProviderConfigRequest {
  enabled: boolean;
  provider: string;
  baseUrl: string;
  model: string;
  apiKey?: string;
  clearApiKey?: boolean;
  timeoutSeconds?: number;
  temperature?: number;
  maxTokens?: number;
}

export interface AiConnectionTestResult {
  success: boolean;
  provider: string;
  model: string;
  endpoint: string;
  isLocalEndpoint: boolean;
  latencyMs: number;
  message: string;
  testedAtUtc: string;
}

export interface AnalyzeAttackEventInput {
  eventName?: string;
  severity?: string;
  clientIp?: string;
  httpMethod?: string;
  requestPath?: string;
  payloadSanitized?: string;
  timestampUtc?: string;
  category?: string;
  tamperProofHash?: string;
}

export interface AnalyzeAttackRequest {
  mode: 'event' | 'batch';
  logId?: string;
  event?: AnalyzeAttackEventInput;
  events?: AnalyzeAttackEventInput[];
  recentLimit?: number;
  language: 'th' | 'en';
  customQuestion?: string;
}

export interface AiThreatAnalysisResult {
  provider: string;
  model: string;
  isLocalEndpoint: boolean;
  piiSanitizedBeforeSend: boolean;
  eventsAnalyzedCount: number;
  latencyMs: number;
  analyzedAtUtc: string;
  summary: string;
  attackClassification: string;
  severityAssessment: string;
  confidence: string;
  mitreTechniques: string[];
  indicatorsOfCompromise: string[];
  recommendedActions: string[];
  /** AI-recommended containment, pending analyst approval (never executed from model output). */
  containmentProposals?: ContainmentProposal[];
  suggestedRuleYaml?: string | null;
  rawModelOutput: string;
  /** Telemetry fields withheld from the model as possible prompt injection ("logId:field (rules)"). */
  quarantinedFields?: string[];
  /** Model citations, each verified by the server against the evidence it was sent. */
  evidenceRefs?: AiEvidenceReference[];
  /** Indicators the model reported that do not occur in the evidence (not in indicatorsOfCompromise). */
  ungroundedIndicators?: string[];
  evidenceRefsMissing?: boolean;
  groundingRatio?: number | null;
  hasUngroundedClaims?: boolean;
}

export interface AiEvidenceReference {
  logId: string;
  timestampUtc?: string | null;
  claim: string;
  grounded: boolean;
  timestampInvalid?: boolean;
}



export interface ContainmentProposal {
  id: string;
  action: 'isolate-host' | 'revoke-session' | 'block-indicator' | string;
  target: string;
  reason: string;
  status: string;
  recommendationDigest: string;
  blastRadius: string;
  blastRadiusEventCount: number;
  decidedBy?: string | null;
  justification?: string | null;
  outcome?: string | null;
}

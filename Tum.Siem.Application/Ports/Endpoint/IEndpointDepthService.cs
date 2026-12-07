// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Endpoint;

namespace Tum.Siem.Application.Ports.Endpoint;

/// <summary>
/// Manages Wazuh-parity endpoint depth capabilities: authentic OS IT Hygiene inventory snapshots,
/// FIM baseline inventories and alert correlation, automated OSV.dev fleet vulnerability correlation,
/// agent groups CRUD, and OS-specific deployment wizard instructions.
/// </summary>
public interface IEndpointDepthService
{
    AgentInventorySnapshotDto SaveInventory(string agentId, string hostname, AgentInventoryReportRequest request);
    AgentInventorySnapshotDto? GetInventory(string agentId);

    /// <summary>AI runtime findings across the fleet (latest inventory per agent), exposed and highest severity first.</summary>
    IReadOnlyList<AiShadowItFindingDto> GetAiShadowItFindings();

    AgentFimSnapshotDto SaveFimSnapshot(string agentId, AgentFimSnapshotRequest request);
    AgentFimSnapshotDto? GetFimSnapshot(string agentId);

    Task<FimModuleSummaryResponse> GetFimSummaryAsync(int eventLimit = 100, int fileLimit = 200, CancellationToken cancellationToken = default);
    Task<AgentExploreDetailResponse?> GetAgentDetailAsync(string agentId, CancellationToken cancellationToken = default);

    Task<AgentVulnerabilityScanResult?> ScanAgentVulnerabilitiesAsync(string agentId, CancellationToken cancellationToken = default);
    FleetVulnerabilitySummaryResponse GetFleetVulnerabilitySummary();

    IReadOnlyList<AgentGroupDto> GetGroups();
    AgentGroupDto CreateGroup(UpsertAgentGroupRequest request);
    AgentGroupDto? UpdateGroup(string groupId, UpsertAgentGroupRequest request);
    bool DeleteGroup(string groupId, out string? rejectionReason);

    DeployAgentWizardResponse BuildDeployWizard(string targetOs, string serverUrl, string? agentGroup);
}

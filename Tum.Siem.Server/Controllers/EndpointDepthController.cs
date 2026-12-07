// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Wazuh-parity endpoint depth controller covering OS IT Hygiene inventories, FIM snapshots,
/// Explore Agent details, automated OSV.dev fleet CVE scanning, Agent Groups, and Deploy Wizard.
/// </summary>
[Authorize]
[ApiController]
[Produces("application/json")]
public sealed class EndpointDepthController : ControllerBase
{
    private readonly IAgentFleetService _agentFleet;
    private readonly IEndpointDepthService _depthService;
    private readonly IEventIngestionPipeline? _pipeline;
    private readonly IAlertDispatcher? _alerts;

    public EndpointDepthController(
        IAgentFleetService agentFleet,
        IEndpointDepthService depthService,
        IEventIngestionPipeline? pipeline = null,
        IAlertDispatcher? alerts = null)
    {
        _agentFleet = agentFleet ?? throw new ArgumentNullException(nameof(agentFleet));
        _depthService = depthService ?? throw new ArgumentNullException(nameof(depthService));
        _pipeline = pipeline;
        _alerts = alerts;
    }

    [AllowAnonymous]
    [HttpPost("/api/agents/{agentId}/inventory")]
    public async Task<IActionResult> IngestInventory(
        string agentId,
        [FromBody] AgentInventoryReportRequest? request,
        CancellationToken cancellationToken = default,
        [FromHeader(Name = AgentsController.AgentTokenHeaderName)] string? agentToken = null)
    {
        var agent = AuthenticateAgent(agentId, agentToken, out IActionResult? errorResult);
        if (errorResult != null || agent == null)
        {
            return errorResult!;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Inventory Payload",
                Detail = "A JSON inventory report payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        // Anonymous agent request: run in the tenant that enrolled the agent, so its store, ledger and alerts are that tenant's.
        using var tenantScope = TenantScope.Use(agent.TenantId);
        var previous = _depthService.GetInventory(agent.AgentId);
        var snapshot = _depthService.SaveInventory(agent.AgentId, agent.Hostname, request);
        await ReportNewAiRuntimesAsync(previous, snapshot, cancellationToken);
        return Ok(snapshot);
    }

    /// <summary>
    /// Seals each AI runtime finding that is new since this agent's previous report as SIEM telemetry, and raises an
    /// alert for an exposed one. Unchanged findings are not re-reported on every inventory cycle. Best effort: a
    /// failure here never rejects the agent's inventory.
    /// </summary>
    private async Task ReportNewAiRuntimesAsync(AgentInventorySnapshotDto? previous, AgentInventorySnapshotDto current, CancellationToken cancellationToken)
    {
        var known = new HashSet<string>((previous?.AiRuntimeFindings ?? Array.Empty<AiShadowItFindingDto>()).Select(Key), StringComparer.Ordinal);
        foreach (var finding in current.AiRuntimeFindings.Where(f => !known.Contains(Key(f))))
        {
            // Separate best-effort boundaries: a telemetry failure must not cost the alert, nor the other way round.
            try
            {
                if (_pipeline != null)
                {
                    await _pipeline.IngestAsync(new TumLogEntry
                    {
                        EventName = finding.Exposed ? "AI.SHADOW_IT.EXPOSED" : "AI.SHADOW_IT.DISCOVERED",
                        Severity = finding.Severity == "High" ? "Critical" : finding.Severity == "Medium" ? "Warning" : "Information",
                        Category = LogCategory.SecurityThreat,
                        ApplicationName = "TUM-Agent",
                        PayloadSanitized = $"agent={current.AgentId} host={current.Hostname} runtime={finding.Runtime} {finding.Evidence}"
                    }, cancellationToken);
                }
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // The finding stays visible in the inventory and the fleet view.
            }

            try
            {
                if (finding.Exposed && _alerts != null)
                {
                    await _alerts.DispatchAlertAsync(new AlertNotification
                    {
                        Title = $"Exposed AI runtime: {finding.Runtime} on {current.Hostname}",
                        Description = $"{finding.Evidence}. Local inference and MCP endpoints are usually unauthenticated; bind to loopback or put an authenticating proxy in front.",
                        RiskScore = finding.Severity == "High" ? 80 : 60,
                        SeverityBand = finding.Severity == "High" ? RiskSeverityBand.High : RiskSeverityBand.Medium,
                        ApplicationName = "TUM-Agent",
                        StandardAction = "AI_SHADOW_IT_EXPOSED"
                    }, cancellationToken);
                }
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // Best effort, as above.
            }
        }

        // Severity is part of identity: a Medium port-only finding that becomes High (process seen) is reported again.
        static string Key(AiShadowItFindingDto f) => $"{f.Runtime}|{f.Severity}|{f.Exposed}|{f.ListenAddress}";
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agents/ai-runtimes")]
    public IActionResult GetAiRuntimeFindings() => Ok(_depthService.GetAiShadowItFindings());

    [AllowAnonymous]
    [HttpPost("/api/agents/{agentId}/fim-snapshot")]
    public IActionResult IngestFimSnapshot(
        string agentId,
        [FromBody] AgentFimSnapshotRequest? request,
        [FromHeader(Name = AgentsController.AgentTokenHeaderName)] string? agentToken = null)
    {
        var agent = AuthenticateAgent(agentId, agentToken, out IActionResult? errorResult);
        if (errorResult != null || agent == null)
        {
            return errorResult!;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid FIM Snapshot Payload",
                Detail = "A JSON FIM snapshot payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        using var tenantScope = TenantScope.Use(agent.TenantId);
        return Ok(_depthService.SaveFimSnapshot(agent.AgentId, request));
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agents/{agentId}/inventory")]
    public IActionResult GetInventory(string agentId)
    {
        var snapshot = _depthService.GetInventory(agentId);
        return snapshot == null
            ? NotFound(new ProblemDetails { Title = "Agent Inventory Not Found", Status = StatusCodes.Status404NotFound })
            : Ok(snapshot);
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agents/{agentId}/fim-inventory")]
    public IActionResult GetFimInventory(string agentId)
    {
        var snapshot = _depthService.GetFimSnapshot(agentId);
        return snapshot == null
            ? NotFound(new ProblemDetails { Title = "Agent FIM Snapshot Not Found", Status = StatusCodes.Status404NotFound })
            : Ok(snapshot);
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agents/{agentId}/detail")]
    public async Task<IActionResult> GetAgentDetail(string agentId, CancellationToken cancellationToken = default)
    {
        var detail = await _depthService.GetAgentDetailAsync(agentId, cancellationToken).ConfigureAwait(false);
        return detail == null
            ? NotFound(new ProblemDetails { Title = "Agent Not Found", Status = StatusCodes.Status404NotFound })
            : Ok(detail);
    }

    [Authorize(Policy = SiemPermissions.PostureScan)]
    [HttpPost("/api/agents/{agentId}/vulnerabilities/scan")]
    public async Task<IActionResult> ScanAgentVulnerabilities(string agentId, CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await _depthService.ScanAgentVulnerabilitiesAsync(agentId, cancellationToken).ConfigureAwait(false);
            return result == null
                ? NotFound(new ProblemDetails { Title = "Agent Not Found", Status = StatusCodes.Status404NotFound })
                : Ok(result);
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Agent Inventory Required",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (OsvUpstreamUnavailableException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Upstream OSV.dev Feed Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable,
                Extensions = { ["errorCode"] = ex.ErrorCode }
            });
        }
    }

    [Authorize(Policy = SiemPermissions.PostureRead)]
    [HttpGet("/api/vulnerabilities/fleet")]
    public IActionResult GetFleetVulnerabilities()
    {
        return Ok(_depthService.GetFleetVulnerabilitySummary());
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agent-groups")]
    public IActionResult GetGroups()
    {
        return Ok(_depthService.GetGroups());
    }

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("/api/agent-groups")]
    public IActionResult CreateGroup([FromBody] UpsertAgentGroupRequest? request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.Name))
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Agent Group", Detail = "Group name is required.", Status = 400 });
        }

        try
        {
            var created = _depthService.CreateGroup(request);
            return Created($"/api/agent-groups/{created.GroupId}", created);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Group Name", Detail = ex.Message, Status = 400 });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Duplicate Agent Group", Detail = ex.Message, Status = 409 });
        }
    }

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPut("/api/agent-groups/{groupId}")]
    public IActionResult UpdateGroup(string groupId, [FromBody] UpsertAgentGroupRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Agent Group Payload", Status = 400 });
        }

        var updated = _depthService.UpdateGroup(groupId, request);
        return updated == null
            ? NotFound(new ProblemDetails { Title = "Agent Group Not Found", Status = 404 })
            : Ok(updated);
    }

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpDelete("/api/agent-groups/{groupId}")]
    public IActionResult DeleteGroup(string groupId)
    {
        if (_depthService.DeleteGroup(groupId, out string? reason))
        {
            return Ok(new { deleted = true, groupId });
        }

        if (!string.IsNullOrEmpty(reason))
        {
            return BadRequest(new ProblemDetails { Title = "Cannot Delete System Group", Detail = reason, Status = 400 });
        }

        return NotFound(new ProblemDetails { Title = "Agent Group Not Found", Status = 404 });
    }

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpGet("/api/agents/deploy-wizard")]
    public IActionResult GetDeployWizard(
        [FromQuery] string os = "linux",
        [FromQuery] string? serverUrl = null,
        [FromQuery] string? group = "default")
    {
        string resolvedServer = !string.IsNullOrWhiteSpace(serverUrl)
            ? serverUrl
            : (Request?.Host.HasValue == true ? $"{Request.Scheme}://{Request.Host}" : "https://localhost:5001");

        return Ok(_depthService.BuildDeployWizard(os, resolvedServer, group));
    }

    private AgentSummaryDto? AuthenticateAgent(string agentId, string? agentToken, out IActionResult? errorResult)
    {
        if (string.IsNullOrWhiteSpace(agentToken))
        {
            errorResult = Unauthorized(new ProblemDetails
            {
                Title = "Agent Authentication Required",
                Detail = $"Missing required '{AgentsController.AgentTokenHeaderName}' header.",
                Status = StatusCodes.Status401Unauthorized
            });
            return null;
        }

        var agent = _agentFleet.RecordHeartbeat(agentId, agentToken, new AgentHeartbeatRequest());
        if (agent == null)
        {
            errorResult = Unauthorized(new ProblemDetails
            {
                Title = "Agent Authentication Failed",
                Detail = "Invalid agent identifier or X-Agent-Token.",
                Status = StatusCodes.Status401Unauthorized
            });
            return null;
        }

        errorResult = null;
        return agent;
    }
}

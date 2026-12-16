// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.


using Tum.Siem.Domain.Entities.Operations;
namespace Tum.Siem.Application.Ports.Endpoint;

/// <summary>
/// Service contract for managing enrolled SIEM endpoint agents, authentication tokens, and live heartbeats.
/// </summary>
public interface IAgentFleetService
{
    /// <summary>
    /// Returns the full enrolled agent fleet inventory with dynamically computed liveness summary counts.
    /// </summary>
    AgentFleetSummaryResponse GetFleetSummary();

    /// <summary>
    /// Enrolls a new endpoint agent, persists only its SHA-256 token hash, and returns the one-time enrollment token.
    /// </summary>
    EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null);

    /// <summary>
    /// Authenticates an agent heartbeat via constant-time token hash verification and updates telemetry.
    /// Returns <c>null</c> (fail-closed) when the agent does not exist or the token is invalid.
    /// </summary>
    AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request);

    /// <summary>
    /// Revokes and removes an enrolled agent from the fleet registry.
    /// </summary>
    bool DeleteAgent(string agentId);

    /// <summary>
    /// Redeems a single-use, short-lived onboarding bootstrap token and renders an OS-specific
    /// unattended install script ('linux' or 'windows'). Returns <c>null</c> (fail-closed) when
    /// the token is missing, invalid, expired, or already redeemed.
    /// </summary>
    string? RedeemInstallScript(string? bootstrapToken, string osPlatform, string? serverBaseUrl = null) => null;

    /// <summary>
    /// Returns the enrolled agent summary for <paramref name="agentId"/> when it exists and belongs to
    /// <paramref name="tenantId"/> (when specified); otherwise <c>null</c>.
    /// </summary>
    AgentSummaryDto? GetEnrolledAgent(string agentId, string? tenantId = null) => null;
}

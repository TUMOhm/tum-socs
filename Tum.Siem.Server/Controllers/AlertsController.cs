// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Outbound alert notification channel administration and live connectivity testing endpoints.
/// </summary>
[Authorize]
[ApiController]
[Route("api/alerts")]
[Produces("application/json")]
public sealed class AlertsController : ControllerBase
{
    private readonly IAlertChannelManagerService _channelManager;
    private readonly IAlertDeduplicationService? _deduplicationService;
    private readonly IExternalNotificationService? _externalNotifications;
    private readonly ITenantContext? _tenantContext;

    public AlertsController(
        IAlertChannelManagerService channelManager,
        IAlertDeduplicationService? deduplicationService = null,
        ITenantContext? tenantContext = null,
        IExternalNotificationService? externalNotifications = null)
    {
        _channelManager = channelManager ?? throw new ArgumentNullException(nameof(channelManager));
        _deduplicationService = deduplicationService;
        _externalNotifications = externalNotifications;
        _tenantContext = tenantContext;
    }

    private string CurrentTenantId => _tenantContext?.TenantId ?? TenantIds.Default;
    private string CurrentActor => User?.Identity?.Name ?? "system";

    /// <summary>
    /// Lists all configured outbound alert channels with masked webhook endpoint URLs.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet("channels")]
    [ProducesResponseType(typeof(IReadOnlyList<AlertChannelDto>), StatusCodes.Status200OK)]
    public IActionResult GetChannels()
    {
        return Ok(_channelManager.GetChannels());
    }

    /// <summary>
    /// Creates a new outbound alert notification channel.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPost("channels")]
    [ProducesResponseType(typeof(AlertChannelDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult CreateChannel([FromBody] CreateAlertChannelRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Alert Channel Payload",
                Detail = "Alert channel request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (channel, error) = _channelManager.CreateChannel(request);
        if (error != null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Alert Channel Validation Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Created($"/api/alerts/channels/{Uri.EscapeDataString(channel!.Id)}", channel);
    }

    /// <summary>
    /// Updates an existing outbound alert notification channel (Admin only).
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPut("channels/{id}")]
    [ProducesResponseType(typeof(AlertChannelDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult UpdateChannel(string id, [FromBody] UpdateAlertChannelRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Alert Channel Payload",
                Detail = "Alert channel update request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (channel, error) = _channelManager.UpdateChannel(id, request);
        if (error != null)
        {
            if (error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Alert Channel Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "Alert Channel Validation Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(channel);
    }

    /// <summary>
    /// Deletes a configured outbound alert notification channel (Admin only).
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsDelete)]
    [HttpDelete("channels/{id}")]
    [ProducesResponseType(typeof(DeleteAlertChannelResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult DeleteChannel(string id)
    {
        var (deleted, error) = _channelManager.DeleteChannel(id);
        if (!deleted)
        {
            if (error != null && error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Alert Channel Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "Alert Channel Deletion Failed",
                Detail = error ?? "Unable to delete alert channel.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(new DeleteAlertChannelResponse
        {
            Deleted = true,
            Id = id.Trim()
        });
    }

    /// <summary>
    /// Dispatches a live HTTP test notification to the specified alert channel (Admin only).
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPost("channels/{id}/test")]
    [ProducesResponseType(typeof(AlertChannelTestResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> TestChannel(string id, CancellationToken cancellationToken)
    {
        var (result, error) = await _channelManager.TestChannelAsync(id, cancellationToken);
        if (error != null)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Alert Channel Not Found",
                Detail = error,
                Status = StatusCodes.Status404NotFound
            });
        }

        return Ok(result);
    }

    /// <summary>
    /// Lists recent external notification delivery audit records for the current tenant.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet("deliveries")]
    [ProducesResponseType(typeof(NotificationDeliveryListResponse), StatusCodes.Status200OK)]
    public IActionResult GetRecentDeliveries([FromQuery] int limit = 100)
    {
        if (_externalNotifications == null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "External Notification Service Unavailable",
                Detail = "External notification service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        var deliveries = _externalNotifications.GetRecentDeliveries(CurrentTenantId, limit);
        return Ok(new NotificationDeliveryListResponse
        {
            Deliveries = deliveries,
            TotalCount = deliveries.Count
        });
    }

    /// <summary>
    /// Lists active deduplicated alert groups for the current tenant.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet("groups")]
    [ProducesResponseType(typeof(AlertGroupListResponse), StatusCodes.Status200OK)]
    public IActionResult GetActiveGroups([FromQuery] int limit = 100)
    {
        if (_deduplicationService == null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Alert Deduplication Unavailable",
                Detail = "Alert deduplication service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        var groups = _deduplicationService.GetActiveGroups(CurrentTenantId, limit);
        return Ok(new AlertGroupListResponse
        {
            Groups = groups,
            TotalCount = groups.Count
        });
    }

    /// <summary>
    /// Returns the current tenant's alert deduplication policy.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet("deduplication/policy")]
    [ProducesResponseType(typeof(AlertDeduplicationPolicyDto), StatusCodes.Status200OK)]
    public IActionResult GetDeduplicationPolicy()
    {
        if (_deduplicationService == null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Alert Deduplication Unavailable",
                Detail = "Alert deduplication service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        return Ok(_deduplicationService.GetPolicy(CurrentTenantId));
    }

    /// <summary>
    /// Updates the current tenant's alert deduplication policy (WORM audited).
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPut("deduplication/policy")]
    [ProducesResponseType(typeof(AlertDeduplicationPolicyDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> UpdateDeduplicationPolicy(
        [FromBody] UpdateAlertDeduplicationPolicyRequest? request,
        CancellationToken cancellationToken)
    {
        if (_deduplicationService == null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Alert Deduplication Unavailable",
                Detail = "Alert deduplication service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Deduplication Policy Payload",
                Detail = "Policy update request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (policy, error) = await _deduplicationService.UpdatePolicyAsync(
            CurrentTenantId,
            request,
            CurrentActor,
            cancellationToken);
        if (error != null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Deduplication Policy Validation Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(policy);
    }

    /// <summary>
    /// Lists scoped alert suppression / allowlist rules for the current tenant.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet("suppressions")]
    [ProducesResponseType(typeof(AlertSuppressionRuleListResponse), StatusCodes.Status200OK)]
    public IActionResult GetSuppressionRules([FromQuery] bool includeExpired = false)
    {
        if (_deduplicationService == null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Alert Deduplication Unavailable",
                Detail = "Alert deduplication service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        var rules = _deduplicationService.GetSuppressionRules(CurrentTenantId, includeExpired);
        return Ok(new AlertSuppressionRuleListResponse
        {
            Rules = rules,
            TotalCount = rules.Count
        });
    }

    /// <summary>
    /// Creates a scoped alert suppression / allowlist rule with mandatory expiration (WORM audited).
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPost("suppressions")]
    [ProducesResponseType(typeof(AlertSuppressionRuleDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> CreateSuppressionRule(
        [FromBody] CreateAlertSuppressionRuleRequest? request,
        CancellationToken cancellationToken)
    {
        if (_deduplicationService == null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Alert Deduplication Unavailable",
                Detail = "Alert deduplication service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Suppression Rule Payload",
                Detail = "Suppression rule request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (rule, error) = await _deduplicationService.CreateSuppressionRuleAsync(
            CurrentTenantId,
            request,
            CurrentActor,
            cancellationToken);
        if (error != null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Suppression Rule Validation Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Created($"/api/alerts/suppressions/{Uri.EscapeDataString(rule!.Id)}", rule);
    }

    /// <summary>
    /// Updates an existing scoped alert suppression / allowlist rule (WORM audited).
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPut("suppressions/{id}")]
    [ProducesResponseType(typeof(AlertSuppressionRuleDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> UpdateSuppressionRule(
        string id,
        [FromBody] UpdateAlertSuppressionRuleRequest? request,
        CancellationToken cancellationToken)
    {
        if (_deduplicationService == null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Alert Deduplication Unavailable",
                Detail = "Alert deduplication service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Suppression Rule Payload",
                Detail = "Suppression rule update request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (rule, error) = await _deduplicationService.UpdateSuppressionRuleAsync(
            CurrentTenantId,
            id,
            request,
            CurrentActor,
            cancellationToken);
        if (error != null)
        {
            if (error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Suppression Rule Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "Suppression Rule Validation Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(rule);
    }

    /// <summary>
    /// Deletes a scoped alert suppression / allowlist rule (WORM audited).
    /// </summary>
    [Authorize(Policy = SiemPermissions.AlertsDelete)]
    [HttpDelete("suppressions/{id}")]
    [ProducesResponseType(typeof(DeleteAlertChannelResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> DeleteSuppressionRule(string id, CancellationToken cancellationToken)
    {
        if (_deduplicationService == null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Alert Deduplication Unavailable",
                Detail = "Alert deduplication service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        var (deleted, error) = await _deduplicationService.DeleteSuppressionRuleAsync(
            CurrentTenantId,
            id,
            CurrentActor,
            cancellationToken);
        if (!deleted)
        {
            if (error != null && error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Suppression Rule Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "Suppression Rule Deletion Failed",
                Detail = error ?? "Unable to delete suppression rule.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(new DeleteAlertChannelResponse
        {
            Deleted = true,
            Id = id.Trim()
        });
    }
}

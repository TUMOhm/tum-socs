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
    private readonly IExternalNotificationService? _externalNotifications;
    private readonly ITenantContext? _tenantContext;

    public AlertsController(
        IAlertChannelManagerService channelManager,
        IExternalNotificationService? externalNotifications = null,
        ITenantContext? tenantContext = null)
    {
        _channelManager = channelManager ?? throw new ArgumentNullException(nameof(channelManager));
        _externalNotifications = externalNotifications;
        _tenantContext = tenantContext;
    }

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

        var deliveries = _externalNotifications.GetRecentDeliveries(_tenantContext?.TenantId ?? TenantIds.Default, limit);
        return Ok(new NotificationDeliveryListResponse
        {
            Deliveries = deliveries,
            TotalCount = deliveries.Count
        });
    }
}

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
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Reports Center API: Tiptap JSON AST templates, scheduled Email/S3 delivery,
/// and delivery run history. Enforces strict server-side AST allowlist validation.
/// </summary>
[ApiController]
[Route("api/reports/center")]
[Produces("application/json")]
public sealed class ReportsCenterController : ControllerBase
{
    private readonly IReportsCenterService _reportsCenter;
    private readonly IAuthorizationService _authorization;

    public ReportsCenterController(IReportsCenterService reportsCenter, IAuthorizationService authorization)
    {
        _reportsCenter = reportsCenter ?? throw new ArgumentNullException(nameof(reportsCenter));
        _authorization = authorization ?? throw new ArgumentNullException(nameof(authorization));
    }

    /// <summary>
    /// Choosing who receives mail from the alert channel's SMTP account, what it says or when it goes out needs the same
    /// permission as editing that channel. Null when allowed.
    /// </summary>
    private Task<bool> CanManageEmailAsync()
        => _authorization.AuthorizeAsync(User, SiemPermissions.AlertsManage).ContinueWith(static t => t.Result.Succeeded, TaskScheduler.Default);

    private ObjectResult ForbiddenEmail(string? detail = null)
        => StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
        {
            Title = "Email delivery not allowed",
            Detail = detail ?? $"Changing or running an email report requires the '{SiemPermissions.AlertsManage}' permission.",
            Status = StatusCodes.Status403Forbidden
        });

    private async Task<IActionResult?> RefuseEmailAsync(bool sendsEmail)
    {
        if (!sendsEmail || await CanManageEmailAsync().ConfigureAwait(false))
        {
            return null;
        }

        return ForbiddenEmail();
    }

    private static bool IsEmail(string? channel)
        => string.Equals(channel?.Trim(), ReportDeliveryChannels.Email, StringComparison.OrdinalIgnoreCase);

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("overview")]
    [ProducesResponseType(typeof(ReportsCenterOverviewDto), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetOverview(CancellationToken cancellationToken = default)
        => Ok(await _reportsCenter.GetOverviewAsync(cancellationToken).ConfigureAwait(false));

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("templates")]
    [ProducesResponseType(typeof(IReadOnlyList<ReportTemplateDto>), StatusCodes.Status200OK)]
    public IActionResult ListTemplates()
        => Ok(_reportsCenter.ListTemplates());

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("templates/{templateId}")]
    [ProducesResponseType(typeof(ReportTemplateDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult GetTemplate(string templateId)
    {
        var template = _reportsCenter.GetTemplate(templateId);
        return template is null ? NotFound() : Ok(template);
    }

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpPost("templates")]
    [ProducesResponseType(typeof(ReportTemplateDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> CreateTemplate([FromBody] SaveReportTemplateRequest request, CancellationToken cancellationToken = default)
    {
        try
        {
            string actor = User.Identity?.Name ?? "system";
            var created = await _reportsCenter.CreateTemplateAsync(request, actor, cancellationToken).ConfigureAwait(false);
            return CreatedAtAction(nameof(GetTemplate), new { templateId = created.TemplateId }, created);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid report template", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Report template limit reached", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpPut("templates/{templateId}")]
    [ProducesResponseType(typeof(ReportTemplateDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> UpdateTemplate(string templateId, [FromBody] SaveReportTemplateRequest request, CancellationToken cancellationToken = default)
    {
        bool allowEmail = await CanManageEmailAsync().ConfigureAwait(false);

        try
        {
            string actor = User.Identity?.Name ?? "system";
            var updated = await _reportsCenter.UpdateTemplateAsync(templateId, request, actor, cancellationToken, allowEmail).ConfigureAwait(false);
            return updated is null ? NotFound() : Ok(updated);
        }
        catch (UnauthorizedAccessException ex)
        {
            return ForbiddenEmail(ex.Message);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid report template", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Cannot change built-in template", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpDelete("templates/{templateId}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> DeleteTemplate(string templateId, CancellationToken cancellationToken = default)
    {
        try
        {
            string actor = User.Identity?.Name ?? "system";
            bool deleted = await _reportsCenter.DeleteTemplateAsync(templateId, actor, cancellationToken).ConfigureAwait(false);
            return deleted ? NoContent() : NotFound();
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Cannot delete report template", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("schedules")]
    [ProducesResponseType(typeof(IReadOnlyList<ReportScheduleDto>), StatusCodes.Status200OK)]
    public IActionResult ListSchedules()
        => Ok(_reportsCenter.ListSchedules());

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpPost("schedules")]
    [ProducesResponseType(typeof(ReportScheduleDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> CreateSchedule([FromBody] SaveReportScheduleRequest request, CancellationToken cancellationToken = default)
    {
        if (await RefuseEmailAsync(IsEmail(request.DeliveryChannel)).ConfigureAwait(false) is { } refused) return refused;

        try
        {
            string actor = User.Identity?.Name ?? "system";
            var created = await _reportsCenter.CreateScheduleAsync(request, actor, cancellationToken).ConfigureAwait(false);
            return Ok(created);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid report schedule", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Report schedule limit reached", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpPut("schedules/{scheduleId}")]
    [ProducesResponseType(typeof(ReportScheduleDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> UpdateSchedule(string scheduleId, [FromBody] SaveReportScheduleRequest request, CancellationToken cancellationToken = default)
    {
        bool allowEmail = await CanManageEmailAsync().ConfigureAwait(false);

        try
        {
            string actor = User.Identity?.Name ?? "system";
            var updated = await _reportsCenter.UpdateScheduleAsync(scheduleId, request, actor, cancellationToken, allowEmail).ConfigureAwait(false);
            return updated is null ? NotFound() : Ok(updated);
        }
        catch (UnauthorizedAccessException ex)
        {
            return ForbiddenEmail(ex.Message);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid report schedule", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpDelete("schedules/{scheduleId}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> DeleteSchedule(string scheduleId, CancellationToken cancellationToken = default)
    {
        string actor = User.Identity?.Name ?? "system";
        bool deleted = await _reportsCenter.DeleteScheduleAsync(scheduleId, actor, cancellationToken).ConfigureAwait(false);
        return deleted ? NoContent() : NotFound();
    }

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpPost("schedules/{scheduleId}/run")]
    [ProducesResponseType(typeof(ReportDeliveryRunDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> RunScheduleNow(string scheduleId, CancellationToken cancellationToken = default)
    {
        bool allowEmail = await CanManageEmailAsync().ConfigureAwait(false);

        try
        {
            string actor = User.Identity?.Name ?? "system";
            var run = await _reportsCenter.RunScheduleNowAsync(scheduleId, actor, cancellationToken, allowEmail).ConfigureAwait(false);
            return Ok(run);
        }
        catch (UnauthorizedAccessException ex)
        {
            return ForbiddenEmail(ex.Message);
        }
        catch (KeyNotFoundException)
        {
            return NotFound();
        }
    }

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("deliveries")]
    [ProducesResponseType(typeof(IReadOnlyList<ReportDeliveryRunDto>), StatusCodes.Status200OK)]
    public IActionResult ListDeliveries([FromQuery] int limit = 50)
        => Ok(_reportsCenter.ListDeliveryRuns(limit));
}

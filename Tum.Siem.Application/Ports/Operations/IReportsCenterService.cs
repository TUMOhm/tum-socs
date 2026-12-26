// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Reports Center service managing Tiptap JSON AST templates,
/// scheduled Email/S3 delivery configurations, and delivery audit runs.
/// </summary>
public interface IReportsCenterService
{
    Task<ReportsCenterOverviewDto> GetOverviewAsync(CancellationToken cancellationToken = default);
    IReadOnlyList<ReportTemplateDto> ListTemplates();
    ReportTemplateDto? GetTemplate(string templateId);
    Task<ReportTemplateDto> CreateTemplateAsync(SaveReportTemplateRequest request, string actorUsername, CancellationToken cancellationToken = default);
    Task<ReportTemplateDto?> UpdateTemplateAsync(string templateId, SaveReportTemplateRequest request, string actorUsername, CancellationToken cancellationToken = default, bool allowEmailDelivery = true);
    Task<bool> DeleteTemplateAsync(string templateId, string actorUsername, CancellationToken cancellationToken = default);
    IReadOnlyList<ReportScheduleDto> ListSchedules();
    Task<ReportScheduleDto> CreateScheduleAsync(SaveReportScheduleRequest request, string actorUsername, CancellationToken cancellationToken = default);
    Task<ReportScheduleDto?> UpdateScheduleAsync(string scheduleId, SaveReportScheduleRequest request, string actorUsername, CancellationToken cancellationToken = default, bool allowEmailDelivery = true);
    Task<bool> DeleteScheduleAsync(string scheduleId, string actorUsername, CancellationToken cancellationToken = default);
    Task<ReportDeliveryRunDto> RunScheduleNowAsync(string scheduleId, string actorUsername, CancellationToken cancellationToken = default, bool allowEmailDelivery = true);

    /// <summary>Runs every enabled schedule whose next run time has passed. Returns how many were run.</summary>
    Task<int> RunDueSchedulesAsync(CancellationToken cancellationToken = default);
    IReadOnlyList<ReportDeliveryRunDto> ListDeliveryRuns(int limit = 50);
}

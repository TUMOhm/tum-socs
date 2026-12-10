// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Models.Alerts;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Evaluates outbound alerts against scoped suppression/allowlist rules and time-window deduplication,
/// persisting rule changes with immutable WORM audit trail entries.
/// </summary>
public interface IAlertDeduplicationService
{
    AlertDeduplicationEvaluation Evaluate(string tenantId, AlertNotification alert);

    AlertDeduplicationPolicyDto GetPolicy(string tenantId);

    Task<(AlertDeduplicationPolicyDto? Policy, string? Error)> UpdatePolicyAsync(
        string tenantId,
        UpdateAlertDeduplicationPolicyRequest request,
        string actor,
        CancellationToken cancellationToken = default);

    IReadOnlyList<AlertGroupRecord> GetActiveGroups(string tenantId, int limit = 100);

    IReadOnlyList<AlertSuppressionRuleDto> GetSuppressionRules(string tenantId, bool includeExpired = false);

    Task<(AlertSuppressionRuleDto? Rule, string? Error)> CreateSuppressionRuleAsync(
        string tenantId,
        CreateAlertSuppressionRuleRequest request,
        string actor,
        CancellationToken cancellationToken = default);

    Task<(AlertSuppressionRuleDto? Rule, string? Error)> UpdateSuppressionRuleAsync(
        string tenantId,
        string id,
        UpdateAlertSuppressionRuleRequest request,
        string actor,
        CancellationToken cancellationToken = default);

    Task<(bool Deleted, string? Error)> DeleteSuppressionRuleAsync(
        string tenantId,
        string id,
        string actor,
        CancellationToken cancellationToken = default);
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Extension port evaluated before automated retention pruning removes aged log segments.
/// Core OSS builds default to allow-all; extension modules may freeze specific dates or tenants.
/// </summary>
public interface IRetentionFreezePolicy
{
    ValueTask<bool> IsSegmentFrozenAsync(
        DateOnly segmentDateUtc,
        string tenantId,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Extension port describing active storage tiering and partitioning parameters per tenant.
/// </summary>
public interface IStoragePolicyProvider
{
    StorageRetentionProfile GetProfile(string tenantId);
}

/// <summary>
/// Extension port for pluggable compliance rule and evidence packs.
/// </summary>
public interface ICompliancePackProvider
{
    IReadOnlyList<CompliancePackDescriptor> GetAdditionalPacks();
}

/// <summary>
/// Extension port for custom report definitions and scheduled report generation.
/// </summary>
public interface ICustomReportProvider
{
    Task<IReadOnlyList<CustomReportSummary>> ListReportsAsync(
        string tenantId,
        CancellationToken cancellationToken = default);
}

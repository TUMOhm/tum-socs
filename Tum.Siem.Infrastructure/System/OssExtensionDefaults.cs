// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Contracts.System;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.System;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Extensibility;

public sealed class OssSystemCapabilitiesProvider : ISystemCapabilitiesProvider
{
    private static readonly SystemCapabilitiesResult Snapshot = new("oss", Array.Empty<string>());

    public SystemCapabilitiesResult GetCapabilities() => Snapshot;
}

public sealed class AllowAllRetentionFreezePolicy : IRetentionFreezePolicy
{
    public ValueTask<bool> IsSegmentFrozenAsync(
        DateOnly segmentDateUtc,
        string tenantId,
        CancellationToken cancellationToken = default) => ValueTask.FromResult(false);
}

public sealed class OssStoragePolicyProvider : IStoragePolicyProvider
{
    private readonly int _retentionDays;

    public OssStoragePolicyProvider(TumLogOptions? options = null)
    {
        _retentionDays = Math.Max(options?.WormRetentionDays ?? 90, 90);
    }

    public StorageRetentionProfile GetProfile(string tenantId)
        => new("daily", _retentionDays, "jsonl.zst");
}

public sealed class EmptyCompliancePackProvider : ICompliancePackProvider
{
    public IReadOnlyList<CompliancePackDescriptor> GetAdditionalPacks()
        => Array.Empty<CompliancePackDescriptor>();
}

public sealed class EmptyCustomReportProvider : ICustomReportProvider
{
    public Task<IReadOnlyList<CustomReportSummary>> ListReportsAsync(
        string tenantId,
        CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<CustomReportSummary>>(Array.Empty<CustomReportSummary>());
}

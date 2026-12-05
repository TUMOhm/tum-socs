// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Operations;

public sealed record StorageRetentionProfile(
    string PartitionGranularity,
    int RetentionDays,
    string ColdFormat,
    string? StoragePolicyName = null);

public sealed record CompliancePackDescriptor(
    string PackId,
    string Name,
    string Jurisdiction,
    string Version);

public sealed record CustomReportSummary(
    string ReportId,
    string Name,
    string Format,
    DateTimeOffset UpdatedAtUtc);

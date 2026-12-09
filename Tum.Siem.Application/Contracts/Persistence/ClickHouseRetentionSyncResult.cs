// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Persistence;

/// <summary>
/// Result of synchronizing runtime retention settings to ClickHouse table TTL.
/// </summary>
public sealed record ClickHouseRetentionSyncResult(
    bool Applied,
    bool Skipped,
    int EffectiveRetentionDays,
    string? ErrorMessage = null);

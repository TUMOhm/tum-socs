// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Identity;

/// <summary>
/// Authenticated user identity metadata.
/// </summary>
public sealed record UserProfileDto
{
    public string Username { get; init; } = string.Empty;
    public string FullName { get; init; } = string.Empty;
    public string Role { get; init; } = string.Empty; // Administrator, SOCAnalyst, ComplianceAuditor
    public string Department { get; init; } = string.Empty;

    /// <summary>The tenant whose stores this session reads and writes.</summary>
    public string TenantId { get; init; } = TenantIds.Default;
    public IReadOnlyList<string> Permissions { get; init; } = Array.Empty<string>();

    /// <summary>Local accounts: the account incarnation (changes when a username is deleted and recreated).</summary>
    public string AccountId { get; init; } = string.Empty;
}

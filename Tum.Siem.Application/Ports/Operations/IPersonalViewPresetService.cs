// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Persists basic per-user dashboard/explorer view presets (filters, columns, and graph mode).
/// </summary>
public interface IPersonalViewPresetService
{
    IReadOnlyList<PersonalViewPresetDto> ListPresets(string username, string tenantId, string? ownerKey = null);
    PersonalViewPresetDto SavePreset(string username, string tenantId, SavePersonalViewPresetRequest request, string? ownerKey = null);
    bool DeletePreset(string username, string tenantId, string presetId, string? ownerKey = null);
}

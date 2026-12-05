// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.System;

/// <summary>
/// Runtime edition and enabled capability identifiers reported by <see cref="Ports.System.ISystemCapabilitiesProvider"/>.
/// </summary>
public sealed record SystemCapabilitiesResult(
    string Edition,
    IReadOnlyCollection<string> Features,
    string? LicensedOrganization = null);

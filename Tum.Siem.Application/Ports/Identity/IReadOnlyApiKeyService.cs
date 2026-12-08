// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Application.Ports.Identity;

/// <summary>
/// Manages scoped, read-only API keys (<c>tum_ro_*</c>) for external telemetry consumers (e.g. Grafana).
/// </summary>
public interface IReadOnlyApiKeyService
{
    IReadOnlyList<ReadOnlyApiKeyDto> ListKeys(string? tenantId = null);
    CreateReadOnlyApiKeyResponse CreateKey(CreateReadOnlyApiKeyRequest request, string createdBy, string tenantId);
    bool RevokeKey(string keyId, string? tenantId = null);
    ReadOnlyApiKeyPrincipal? ValidateKey(string? rawKey);
}

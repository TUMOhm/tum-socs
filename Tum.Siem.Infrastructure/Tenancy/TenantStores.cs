// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Infrastructure.Tenancy;

/// <summary>Names of a tenant's own stores.</summary>
public static class TenantStores
{
    /// <summary>The tenant's Postgres schema: "tenant_" + id with '-' as '_' (ids are already lowercase and short).</summary>
    public static string SchemaName(string tenantId)
        => TenantIds.IsValid(tenantId) && tenantId != TenantIds.Default
            ? "tenant_" + tenantId.Replace('-', '_')
            : throw new ArgumentException($"No separate schema for tenant '{tenantId}'.", nameof(tenantId));
}

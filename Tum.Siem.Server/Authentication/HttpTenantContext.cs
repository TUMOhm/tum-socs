// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Authentication;

/// <summary>
/// The authenticated caller's tenant claim; "default" for anonymous requests and work outside a request, and always
/// "default" while Siem:Tenancy:Enabled is off (no tenant-aware service may then pick another tenant).
/// </summary>
public sealed class HttpTenantContext : ITenantContext
{
    private readonly IHttpContextAccessor _http;
    private readonly bool _enabled;

    public HttpTenantContext(IHttpContextAccessor http, bool enabled = true)
    {
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _enabled = enabled;
    }

    public string TenantId
        => !_enabled ? TenantIds.Default : TenantScope.Current ?? (_http.HttpContext?.User.FindFirst(BearerAuthenticationDefaults.TenantClaimType)?.Value is { Length: > 0 } tenant
            ? tenant
            : TenantIds.Default);
}

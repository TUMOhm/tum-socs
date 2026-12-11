// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Exposes configured and bound HTTP/HTTPS listener endpoints and Kestrel certificate targets
/// to the Infrastructure diagnostics layer without coupling Infrastructure to ASP.NET Core.
/// </summary>
public interface IHttpListenerInfoProvider
{
    IReadOnlyList<string> GetBoundHttpAddresses();
    IReadOnlyList<string> GetConfiguredHttpUrls();
    IReadOnlyList<ConfiguredTlsCertificateInfo> GetConfiguredHttpCertificates();
}

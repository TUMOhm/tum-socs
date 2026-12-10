// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;

namespace Tum.Siem.Server.Extensions;

/// <summary>
/// Reads active Kestrel bound addresses and configured HTTPS certificates from host configuration
/// for <see cref="Tum.Siem.Application.Ports.Operations.IApplianceDiagnosticsService"/>.
/// </summary>
public sealed class ServerHttpListenerInfoProvider : IHttpListenerInfoProvider
{
    private readonly IConfiguration _configuration;
    private readonly IServer? _server;

    public ServerHttpListenerInfoProvider(IConfiguration configuration, IServer? server = null)
    {
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _server = server;
    }

    public IReadOnlyList<string> GetBoundHttpAddresses()
    {
        var addresses = _server?.Features.Get<IServerAddressesFeature>()?.Addresses;
        if (addresses == null || addresses.Count == 0)
        {
            return Array.Empty<string>();
        }

        return addresses.ToArray();
    }

    public IReadOnlyList<string> GetConfiguredHttpUrls()
        => TlsBoundary.ListeningUrls(_configuration);

    public IReadOnlyList<ConfiguredTlsCertificateInfo> GetConfiguredHttpCertificates()
    {
        var certs = new List<ConfiguredTlsCertificateInfo>();

        string? defaultPath = _configuration["Kestrel:Certificates:Default:Path"];
        if (!string.IsNullOrWhiteSpace(defaultPath))
        {
            certs.Add(new ConfiguredTlsCertificateInfo(
                Name: "default",
                CertificatePath: defaultPath.Trim(),
                KeyPath: _configuration["Kestrel:Certificates:Default:KeyPath"]?.Trim(),
                Password: _configuration["Kestrel:Certificates:Default:Password"],
                ExpectedHostName: null));
        }

        foreach (var endpoint in _configuration.GetSection("Kestrel:Endpoints").GetChildren())
        {
            string? path = endpoint["Certificate:Path"];
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            string? expectedHost = null;
            string? url = endpoint["Url"];
            if (!string.IsNullOrWhiteSpace(url) && Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
            {
                string host = uri.Host;
                if (!string.IsNullOrWhiteSpace(host) && host is not ("*" or "+" or "0.0.0.0" or "::" or "[::]"))
                {
                    expectedHost = host;
                }
            }

            certs.Add(new ConfiguredTlsCertificateInfo(
                Name: endpoint.Key,
                CertificatePath: path.Trim(),
                KeyPath: endpoint["Certificate:KeyPath"]?.Trim(),
                Password: endpoint["Certificate:Password"],
                ExpectedHostName: expectedHost));
        }

        return certs;
    }
}

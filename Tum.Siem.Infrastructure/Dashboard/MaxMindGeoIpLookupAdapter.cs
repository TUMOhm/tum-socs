// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using MaxMind.GeoIP2;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Dashboard;
using Tum.Siem.Application.Ports.Dashboard;
using Tum.Siem.Domain.Configuration;

namespace Tum.Siem.Infrastructure.Dashboard;

/// <summary>
/// Offline MaxMind GeoIP2 / GeoLite2 (.mmdb) adapter.
/// Fails gracefully when no database file is configured or present, and never fabricates coordinates.
/// </summary>
public sealed class MaxMindGeoIpLookupAdapter : IGeoIpLookupPort, IDisposable
{
    private readonly DatabaseReader? _cityReader;
    private readonly DatabaseReader? _asnReader;
    private readonly ILogger<MaxMindGeoIpLookupAdapter> _logger;

    public MaxMindGeoIpLookupAdapter(
        IOptions<GeoIpOptions> options,
        ILogger<MaxMindGeoIpLookupAdapter> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        var cfg = options.Value;
        _cityReader = TryOpenReader(cfg.DatabasePath, "GeoIP City", "City");
        _asnReader = TryOpenReader(cfg.AsnDatabasePath, "GeoIP ASN", "ASN");
    }

    public bool IsAvailable => _cityReader is not null;

    public GeoIpLocation? Lookup(string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(ipAddress) || !IPAddress.TryParse(ipAddress.Trim(), out var ip))
        {
            return null;
        }

        if (IsNonPublicAddress(ip))
        {
            return new GeoIpLocation(null, null, null, null, null, null, null, IsPrivateIp: true);
        }

        if (_cityReader is null)
        {
            return null;
        }

        return LookupFromReaders(ip, ipAddress);
    }

    [ExcludeFromCodeCoverage(Justification = "Requires external GeoLite2-City.mmdb binary dataset.")]
    private GeoIpLocation? LookupFromReaders(IPAddress ip, string ipAddress)
    {
        if (_cityReader is null)
        {
            return null;
        }

        MaxMind.GeoIP2.Responses.CityResponse? city;
        try
        {
            if (!_cityReader.TryCity(ip, out city) || city is null)
            {
                return null;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "GeoIP City lookup failed for {IpAddress}; degrading gracefully.", ipAddress);
            return null;
        }

        string? asnLabel = null;
        if (_asnReader is not null)
        {
            try
            {
                if (_asnReader.TryAsn(ip, out var asn) && asn is not null && asn.AutonomousSystemNumber.HasValue)
                {
                    asnLabel = string.IsNullOrWhiteSpace(asn.AutonomousSystemOrganization)
                        ? $"AS{asn.AutonomousSystemNumber.Value}"
                        : $"AS{asn.AutonomousSystemNumber.Value} {asn.AutonomousSystemOrganization}";
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "GeoIP ASN lookup failed for {IpAddress}; continuing without ASN.", ipAddress);
            }
        }

        var province = city.MostSpecificSubdivision?.Name;
        if (string.IsNullOrWhiteSpace(province) && city.Subdivisions.Count > 0)
        {
            province = city.Subdivisions[0].Name;
        }

        return new GeoIpLocation(
            CountryIso: city.Country?.IsoCode,
            CountryName: city.Country?.Name,
            Province: province,
            City: city.City?.Name,
            Latitude: city.Location?.Latitude,
            Longitude: city.Location?.Longitude,
            Asn: asnLabel,
            IsPrivateIp: false);
    }

    internal static bool IsNonPublicAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (!ip.TryWriteBytes(b, out _))
            {
                return true;
            }

            // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, >=224.0.0.0
            return b[0] == 0
                || b[0] == 10
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                || b[0] == 127
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || b[0] >= 224;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.Equals(IPAddress.IPv6None))
            {
                return true;
            }

            Span<byte> b = stackalloc byte[16];
            if (!ip.TryWriteBytes(b, out _))
            {
                return true;
            }

            // fc00::/7 Unique Local Address
            return (b[0] & 0xFE) == 0xFC;
        }

        return true;
    }

    private DatabaseReader? TryOpenReader(string? path, string label, string expectedDbTypeToken)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            var resolved = Path.IsPathRooted(path) ? path : Path.Combine(AppContext.BaseDirectory, path);
            if (!File.Exists(resolved))
            {
                _logger.LogWarning("{Label} database file not found at {Path}; GeoIP enrichment disabled.", label, resolved);
                return null;
            }

            var reader = new DatabaseReader(resolved);
            var dbType = reader.Metadata.DatabaseType ?? string.Empty;
            if (!dbType.Contains(expectedDbTypeToken, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning("{Label} database at {Path} has unexpected type '{DbType}'; expected '{Expected}'. Disabling.", label, resolved, dbType, expectedDbTypeToken);
                reader.Dispose();
                return null;
            }

            return reader;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to open {Label} database at {Path}; GeoIP enrichment disabled.", label, path);
            return null;
        }
    }

    public void Dispose()
    {
        _cityReader?.Dispose();
        _asnReader?.Dispose();
    }
}

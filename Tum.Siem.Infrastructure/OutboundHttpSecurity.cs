// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Http;
using System.Net.Sockets;

namespace Tum.Siem.Infrastructure;

/// <summary>
/// Shared SSRF, DNS-rebinding, redirect-blocking, and secret-file-permission helpers for outbound infrastructure clients.
/// </summary>
internal static class OutboundHttpSecurity
{
    internal static readonly IPAddress AwsIpv4ImdsAddress = new(new byte[] { 169, 254, 169, 254 });
    internal static readonly IPAddress AwsEcsMetadataAddress = new(new byte[] { 169, 254, 170, 2 });
    internal static readonly IPAddress AwsIpv6ImdsAddress = new(new byte[] { 0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 });

    private static readonly HashSet<string> BlockedMetadataHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        AwsIpv4ImdsAddress.ToString(),
        AwsEcsMetadataAddress.ToString(),
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        AwsIpv6ImdsAddress.ToString()
    };

    public static bool IsBlockedMetadataOrLinkLocalHost(string host, bool allowUniqueLocal = false)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return true;
        }

        string normalized = host.Trim().TrimEnd('.');
        if (BlockedMetadataHosts.Contains(normalized))
        {
            return true;
        }

        return IPAddress.TryParse(normalized, out var ip) && IsBlockedMetadataOrLinkLocalAddress(ip, allowUniqueLocal);
    }

    public static bool IsBlockedMetadataOrLinkLocalAddress(IPAddress ip, bool allowUniqueLocal = false)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            // 169.254.0.0/16 (AWS/GCP/Azure link-local IMDS), 0.0.0.0/8 (unspecified/this-network),
            // or 100.100.100.200 (Alibaba Cloud ECS instance metadata service)
            return (b[0] == 169 && b[1] == 254) ||
                   b[0] == 0 ||
                   (b[0] == 100 && b[1] == 100 && b[2] == 100 && b[3] == 200);
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.Equals(IPAddress.IPv6None) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(AwsIpv6ImdsAddress))
            {
                return true;
            }

            byte[] b = ip.GetAddressBytes();
            // fe80::/10 (link-local) is always blocked; fd00::/8 (ULA) is blocked unless an addressFilter policy governs it
            bool isLinkLocal = b[0] == 0xfe && (b[1] & 0xc0) == 0x80;
            bool isUla = !allowUniqueLocal && b[0] == 0xfd;
            return isUla || isLinkLocal;
        }

        return false;
    }

    /// <summary>
    /// Returns true when <paramref name="ip"/> is loopback, link-local/metadata, RFC1918 private,
    /// CGNAT (100.64.0.0/10), or IPv6 ULA (fc00::/7).
    /// </summary>
    public static bool IsPrivateOrLoopbackAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || IsBlockedMetadataOrLinkLocalAddress(ip, allowUniqueLocal: false))
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (CGNAT)
            return b[0] == 10 ||
                   (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                   (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] b = ip.GetAddressBytes();
            // fc00::/7 (Unique Local Address)
            return (b[0] & 0xfe) == 0xfc;
        }

        return false;
    }

    /// <summary>
    /// Checks whether <paramref name="host"/> matches an explicit SSRF allowlist entry (exact or *.suffix).
    /// </summary>
    public static bool IsHostAllowlisted(string? host, System.Collections.Generic.IReadOnlyList<string>? allowedHosts)
    {
        if (string.IsNullOrWhiteSpace(host) || allowedHosts == null || allowedHosts.Count == 0)
        {
            return false;
        }

        string trimmed = host.Trim().TrimEnd('.');
        foreach (string entry in allowedHosts)
        {
            if (string.IsNullOrWhiteSpace(entry))
            {
                continue;
            }

            string pattern = entry.Trim().TrimEnd('.');
            if (pattern.StartsWith("*.", StringComparison.Ordinal))
            {
                string suffix = pattern[1..]; // ".example.com"
                if (trimmed.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) && trimmed.Length > suffix.Length)
                {
                    return true;
                }
            }
            else if (string.Equals(trimmed, pattern, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Creates an SSRF-hardened <see cref="SocketsHttpHandler"/> with HTTP redirects and ambient OS/env
    /// proxies disabled (<see cref="SocketsHttpHandler.UseProxy"/> = <c>false</c>) so DNS resolution and
    /// metadata/link-local IP blocking apply directly to the target host rather than a proxy server.
    /// </summary>
    /// <param name="addressFilter">Optional extra policy on (host, resolved address); a refused address blocks the request.</param>
    /// <param name="requestFilter">Optional policy on (request that opens the connection, resolved address), checked at connect time.</param>
    public static SocketsHttpHandler CreateSsrfProtectedHandler(
        Func<string, IPAddress, bool>? addressFilter = null,
        Func<HttpRequestMessage?, IPAddress, bool>? requestFilter = null)
    {
        bool allowUniqueLocalForFilter = addressFilter != null;
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectCallback = async (context, cancellationToken) =>
            {
                string host = context.DnsEndPoint.Host;
                if (IsBlockedMetadataOrLinkLocalHost(host, allowUniqueLocalForFilter))
                {
                    throw new HttpRequestException($"Blocked outbound request to metadata/link-local host '{host}'.");
                }

                IPAddress[] addresses = IPAddress.TryParse(host, out var literalIp)
                    ? [literalIp]
                    : await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);

                if (addresses.Length == 0 || addresses.Any(a => IsBlockedMetadataOrLinkLocalAddress(a, allowUniqueLocalForFilter)))
                {
                    throw new HttpRequestException($"Blocked outbound request because DNS resolution for '{host}' returned an empty or restricted metadata/link-local IP address.");
                }

                if (addressFilter != null && addresses.Any(a => !addressFilter(host, a)))
                {
                    throw new HttpRequestException($"Blocked outbound request: '{host}' resolves to a private-network address that is not allowlisted.");
                }

                if (requestFilter != null && addresses.Any(a => !requestFilter(context.InitialRequestMessage, a)))
                {
                    throw new HttpRequestException($"Blocked outbound request: '{host}' now resolves to an address this request may not reach.");
                }

                Exception? lastError = null;
                foreach (var address in addresses)
                {
                    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                    {
                        NoDelay = true
                    };
                    try
                    {
                        await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), cancellationToken).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (OperationCanceledException)
                    {
                        socket.Dispose();
                        throw;
                    }
                    catch (Exception ex)
                    {
                        socket.Dispose();
                        lastError = ex;
                    }
                }

                throw lastError ?? new HttpRequestException($"Unable to connect to resolved addresses for '{host}'.");
            }
        };
    }

    public static void RestrictUnixFilePermissions(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch
        {
            // Ignore filesystems that do not support POSIX permissions.
        }
    }
}

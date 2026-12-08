// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// ClickHouse columnar log store settings, bound from <c>Siem:Storage:ClickHouse</c>
/// (environment: <c>Siem__Storage__ClickHouse__Endpoint</c>, ...).
/// The store is enabled only when <see cref="Endpoint"/> is set, mirroring how the
/// PostgreSQL control plane is enabled only when its connection string is set.
/// </summary>
public sealed class ClickHouseStorageOptions
{
    public const string SectionName = "Siem:Storage:ClickHouse";

    public string? Endpoint { get; set; }
    public string Database { get; set; } = "tum_siem";
    public string Table { get; set; } = "tum_security_logs";
    public string? Username { get; set; }
    public string? Password { get; set; }

    /// <summary>
    /// Allow sending credentials over plain <c>http://</c> to a non-loopback host. Set this only when the
    /// network path is private (e.g. a docker-compose network or an in-cluster Service).
    /// </summary>
    public bool AllowInsecureTransport { get; set; }

    /// <summary>Ledger entries written to ClickHouse per insert.</summary>
    public int BatchSize { get; set; } = 5000;

    /// <summary>
    /// Retention period in days for ClickHouse TTL (default: 90 days per Thai CCA Sec 26 baseline;
    /// values 1..89 are clamped to 90; 0 disables table-level TTL).
    /// </summary>
    public int RetentionDays { get; set; } = 90;

    /// <summary>
    /// Retention period in days for ClickHouse OT telemetry metrics TTL (<c>ot_telemetry_metrics</c>, default 90 days).
    /// </summary>
    public int OtTelemetryRetentionDays { get; set; } = 90;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Endpoint);

    /// <summary>
    /// Replication checkpoint file for this destination. It is keyed on endpoint, database and table, so
    /// pointing the store somewhere else starts a fresh checkpoint and the new destination receives the
    /// whole retained ledger (replay is idempotent), instead of silently inheriting the old position.
    /// </summary>
    public string CheckpointFileName
    {
        get
        {
            string trimmedEndpoint = Endpoint?.Trim().TrimEnd('/') ?? string.Empty;
        string normalizedEndpoint = Uri.TryCreate(trimmedEndpoint, UriKind.Absolute, out var endpointUri)
            ? endpointUri.GetLeftPart(UriPartial.Authority).ToLowerInvariant() + endpointUri.AbsolutePath.TrimEnd('/')
            : trimmedEndpoint;
        string identity = $"{normalizedEndpoint}|{Database}|{Table}";
            string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(identity)));
            return $"clickhouse-{hash[..12].ToLowerInvariant()}.checkpoint.json";
        }
    }


    /// <summary>
    /// Fails start-up if credentials would cross a network in cleartext without an explicit opt-in.
    /// </summary>
    /// <exception cref="InvalidOperationException">Insecure configuration.</exception>
    public void Validate()
    {
        if (!IsConfigured)
        {
            return;
        }

        if (!Uri.TryCreate(Endpoint!.Trim(), UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException($"{SectionName}:Endpoint must be an absolute http(s) URL.");
        }

        if (BatchSize < 1)
        {
            throw new InvalidOperationException($"{SectionName}:BatchSize must be at least 1.");
        }

        if (OtTelemetryRetentionDays < 1 || OtTelemetryRetentionDays > 36500)
        {
            throw new InvalidOperationException($"{SectionName}:OtTelemetryRetentionDays must be between 1 and 36500.");
        }

        bool sendsCredentials = !string.IsNullOrEmpty(Username) || !string.IsNullOrEmpty(Password);
        bool isLoopback = uri.IsLoopback || (IPAddress.TryParse(uri.Host, out var ip) && IPAddress.IsLoopback(ip));
        if (sendsCredentials && uri.Scheme == Uri.UriSchemeHttp && !isLoopback)
        {
            if (!IsPrivateOrInClusterHost(uri.Host))
            {
                throw new InvalidOperationException(
                    $"{SectionName}: credentials cannot be sent over http:// to external host '{uri.Host}'. Use an https:// endpoint.");
            }

            if (!AllowInsecureTransport)
            {
                throw new InvalidOperationException(
                    $"{SectionName}: credentials would be sent in cleartext to {uri.Host}. Use an https:// endpoint, " +
                    $"or set {SectionName}:AllowInsecureTransport=true if the network path is private.");
            }
        }
    }

    internal static bool IsPrivateOrInClusterHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (IPAddress.IsLoopback(ip))
            {
                return true;
            }

            byte[] bytes = ip.GetAddressBytes();
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && bytes.Length == 4)
            {
                return bytes[0] == 10 ||
                       (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                       (bytes[0] == 192 && bytes[1] == 168) ||
                       (bytes[0] == 169 && bytes[1] == 254);
            }

            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && bytes.Length == 16)
            {
                return (bytes[0] & 0xfe) == 0xfc || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80);
            }

            return false;
        }

        // Single-label Docker/K8s service names (e.g. "clickhouse") or internal cluster suffixes.
        return !host.Contains('.', StringComparison.Ordinal) ||
               host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".svc.cluster.local", StringComparison.OrdinalIgnoreCase);
    }
}

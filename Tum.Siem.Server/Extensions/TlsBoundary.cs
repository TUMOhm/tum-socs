// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Server.Extensions;

/// <summary>
/// Fail-closed start-up check for TUM_REQUIRE_TLS=true: every listening URL is https:// and the server certificate (and
/// PEM key) exist. One http:// binding next to an https:// one would still serve the API, and bearer tokens, in clear text.
/// </summary>
public static class TlsBoundary
{
    /// <summary>The URLs Kestrel will listen on: the urls setting (ASPNETCORE_URLS, --urls) and every Kestrel:Endpoints:*:Url.</summary>
    public static IReadOnlyList<string> ListeningUrls(IConfiguration configuration)
    {
        var sources = new List<string?>
        {
            configuration["urls"] ?? configuration["ASPNETCORE_URLS"] ?? Environment.GetEnvironmentVariable("ASPNETCORE_URLS")
        };
        sources.AddRange(configuration.GetSection("Kestrel:Endpoints").GetChildren().Select(e => e["Url"]));
        return sources
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .SelectMany(s => s!.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToList();
    }

    public static void Validate(IReadOnlyList<string> urls, string? certPath, string? keyPath)
    {
        if (urls.Count == 0)
        {
            throw new InvalidOperationException(
                "Fail-closed TLS boundary violation: TUM_REQUIRE_TLS=true requires an https:// binding in ASPNETCORE_URLS.");
        }

        if (urls.FirstOrDefault(u => !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) is { } plaintext)
        {
            throw new InvalidOperationException(
                $"Fail-closed TLS boundary violation: TUM_REQUIRE_TLS=true but '{plaintext}' is not an https:// binding. " +
                "Remove every http:// URL (ASPNETCORE_URLS, --urls, Kestrel:Endpoints); terminate plaintext at a proxy if you need a redirect.");
        }

        if (string.IsNullOrWhiteSpace(certPath) || !File.Exists(certPath))
        {
            throw new InvalidOperationException(
                $"Fail-closed TLS boundary violation: Server TLS certificate not found at '{certPath ?? "(unset)"}'. " +
                "Generate certificates first with: docker compose -f generate-certs.yml run --rm cert-generator");
        }

        bool isPemCert = certPath.EndsWith(".pem", StringComparison.OrdinalIgnoreCase)
            || certPath.EndsWith(".crt", StringComparison.OrdinalIgnoreCase);
        if (isPemCert && (string.IsNullOrWhiteSpace(keyPath) || !File.Exists(keyPath)))
        {
            throw new InvalidOperationException(
                $"Fail-closed TLS boundary violation: Server TLS private key not found at '{keyPath ?? "(unset)"}'.");
        }
    }
}

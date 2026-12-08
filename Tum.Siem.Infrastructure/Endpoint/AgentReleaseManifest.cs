// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Tum.Siem.Domain.Configuration;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>One downloadable agent binary from a release manifest.</summary>
public sealed record AgentReleaseArtifact(string Url, string Sha256, long Size);

/// <summary>
/// The agent release manifest written by release.yml: version plus one artifact per runtime identifier.
/// Only a fully valid manifest is used; anything else leaves installers exactly as they were (no unverified download).
/// </summary>
public sealed class AgentReleaseManifest
{
    public static readonly IReadOnlyList<string> SupportedRids = ["linux-x64", "win-x64"];
    private static readonly Regex Sha256Hex = new("^[0-9a-f]{64}$", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    // The URL is pasted into shell and PowerShell source, so only plain ASCII URL characters are allowed: no quotes of any
    // kind (PowerShell also treats typographic quotes as string delimiters), no spaces, '$', '`', or backslash.
    private static readonly Regex SafeHttpsUrl = new(@"^https://[A-Za-z0-9._~:/?#@!&()*+,;=%-]+$", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    public string Version { get; }
    public IReadOnlyDictionary<string, AgentReleaseArtifact> Artifacts { get; }

    private AgentReleaseManifest(string version, IReadOnlyDictionary<string, AgentReleaseArtifact> artifacts)
    {
        Version = version;
        Artifacts = artifacts;
    }

    /// <summary>The artifact for an installer OS ("linux" or "windows"), or null.</summary>
    public AgentReleaseArtifact? ForOs(string? osPlatform) =>
        Artifacts.GetValueOrDefault(string.Equals(osPlatform, "windows", StringComparison.OrdinalIgnoreCase) ? "win-x64" : "linux-x64");

    /// <summary>Parses and validates a manifest. Returns null with a reason when anything is wrong.</summary>
    public static AgentReleaseManifest? Parse(string json, out string? error)
    {
        error = null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "the manifest must be a JSON object";
                return null;
            }

            string version = root.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()!.Trim() : "";
            if (version.Length == 0)
            {
                error = "missing version";
                return null;
            }

            if (!root.TryGetProperty("artifacts", out var arts) || arts.ValueKind != JsonValueKind.Object)
            {
                error = "missing artifacts";
                return null;
            }

            var artifacts = new Dictionary<string, AgentReleaseArtifact>(StringComparer.Ordinal);
            foreach (var prop in arts.EnumerateObject())
            {
                if (!SupportedRids.Contains(prop.Name))
                {
                    error = $"unsupported runtime '{prop.Name}'";
                    return null;
                }

                var a = prop.Value;
                if (a.ValueKind != JsonValueKind.Object)
                {
                    error = $"artifact '{prop.Name}' must be a JSON object";
                    return null;
                }

                string url = a.TryGetProperty("url", out var u) && u.ValueKind == JsonValueKind.String ? u.GetString()! : "";
                string sha = a.TryGetProperty("sha256", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString()!.ToLowerInvariant() : "";
                long size = a.TryGetProperty("size", out var z) && z.ValueKind == JsonValueKind.Number && z.TryGetInt64(out long n) ? n : 0;

                if (!SafeHttpsUrl.IsMatch(url) || !Uri.TryCreate(url, UriKind.Absolute, out _))
                {
                    error = $"artifact '{prop.Name}' needs an https URL without quotes, spaces or shell characters";
                    return null;
                }

                if (!Sha256Hex.IsMatch(sha))
                {
                    error = $"artifact '{prop.Name}' needs a 64-hex sha256";
                    return null;
                }

                if (size <= 0)
                {
                    error = $"artifact '{prop.Name}' needs a positive size";
                    return null;
                }

                artifacts[prop.Name] = new AgentReleaseArtifact(url, sha, size);
            }

            if (artifacts.Count == 0)
            {
                error = "no artifacts";
                return null;
            }

            return new AgentReleaseManifest(version, artifacts);
        }
        catch (JsonException ex)
        {
            error = $"invalid JSON: {ex.Message}";
            return null;
        }
    }

    /// <summary>
    /// Loads the configured manifest once (file first, then HTTPS URL). Any failure is logged and yields null,
    /// so installers fall back to their previous behaviour.
    /// </summary>
    public static AgentReleaseManifest? Load(AgentReleaseOptions? options, ILogger logger, Func<string, string>? fetchUrl = null)
    {
        if (options == null || (string.IsNullOrWhiteSpace(options.ReleaseManifestPath) && string.IsNullOrWhiteSpace(options.ReleaseManifestUrl)))
        {
            return null;
        }

        string source = !string.IsNullOrWhiteSpace(options.ReleaseManifestPath) ? options.ReleaseManifestPath.Trim() : options.ReleaseManifestUrl!.Trim();
        try
        {
            string json;
            if (!string.IsNullOrWhiteSpace(options.ReleaseManifestPath))
            {
                json = File.ReadAllText(source);
            }
            else
            {
                if (!Uri.TryCreate(source, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                {
                    logger.LogWarning("Agent release manifest URL must be https; installers keep their manual binary settings.");
                    return null;
                }

                json = (fetchUrl ?? FetchHttps)(source);
            }

            var manifest = Parse(json, out string? error);
            if (manifest == null)
            {
                logger.LogWarning("Agent release manifest rejected ({Reason}); installers keep their manual binary settings.", error);
            }

            return manifest;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Any read failure (I/O, HTTP, timeout, an odd declared charset...) means "no manifest", never a failed
            // redemption: the bootstrap token is already spent by then.
            logger.LogWarning(ex, "Agent release manifest could not be read; installers keep their manual binary settings.");
            return null;
        }
    }

    private static string FetchHttps(string url)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        // Bytes, then UTF-8: the manifest is JSON (UTF-8 by definition), so the server's declared charset is not trusted.
        byte[] body = http.GetByteArrayAsync(url).GetAwaiter().GetResult();
        return System.Text.Encoding.UTF8.GetString(body).TrimStart('﻿'); // JsonDocument rejects a leading BOM
    }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text;
using System.Text.Json;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Domain.Configuration;

namespace Tum.Siem.Infrastructure.ThreatIntel;

/// <summary>
/// The outcome of parsing one feed body. <see cref="Malformed"/> counts lines or attributes that were not valid
/// indicators; <see cref="Unsupported"/> counts valid records of a kind the matcher does not use (URLs, e-mail
/// addresses, ...). <see cref="Error"/> is set only when the body as a whole is unusable (e.g. not JSON).
/// </summary>
public sealed record IocParseResult(IocSnapshot Snapshot, int Malformed, int Unsupported, string? Error = null);

/// <summary>Parsers for the supported feed formats. Never throw: bad input is counted and skipped.</summary>
public static class IocFeedParser
{
    public static IocParseResult Parse(IocFeedFormat format, string content) => format switch
    {
        IocFeedFormat.MispJson => ParseMisp(content),
        IocFeedFormat.FeodoIpBlocklist => ParseLines(content, (b, line) => b.AddIp(line) ? LineResult.Added : LineResult.Malformed),
        IocFeedFormat.UrlhausHostfile => ParseLines(content, ParseHostLine),
        IocFeedFormat.ThreatFoxCsv => ParseThreatFox(content),
        IocFeedFormat.MalwareBazaarSha256 => ParseLines(content, (b, line) =>
            line.Length == 64 && b.AddHash(line, IocType.Sha256) ? LineResult.Added : LineResult.Malformed),
        _ => new IocParseResult(IocSnapshot.Empty, 0, 0, $"Unsupported feed format {format}.")
    };

    private enum LineResult { Added, Malformed, Unsupported }

    private static IocParseResult ParseLines(string content, Func<IocSnapshot.Builder, string, LineResult> parseLine)
    {
        var builder = new IocSnapshot.Builder();
        int malformed = 0, unsupported = 0;
        foreach (string line in Lines(content))
        {
            switch (parseLine(builder, line))
            {
                case LineResult.Malformed: malformed++; break;
                case LineResult.Unsupported: unsupported++; break;
            }
        }

        return Result(builder, malformed, unsupported);
    }

    /// <summary>
    /// A body whose every record is malformed (an HTML login page, a truncated or foreign export) is unusable as a
    /// whole. An empty export, or one holding only valid records the matcher does not use, still succeeds.
    /// </summary>
    private static IocParseResult Result(IocSnapshot.Builder builder, int malformed, int unsupported)
    {
        var snapshot = builder.Build();
        return snapshot.IsEmpty && malformed > 0 && unsupported == 0
            ? new IocParseResult(IocSnapshot.Empty, malformed, 0, "No valid indicator found in the feed body (not the expected format).")
            : new IocParseResult(snapshot, malformed, unsupported);
    }

    /// <summary>Trimmed non-blank lines that are not <c>#</c> comments.</summary>
    private static IEnumerable<string> Lines(string content)
    {
        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            line = line.Trim().TrimStart('\uFEFF');
            if (line.Length > 0 && line[0] != '#')
            {
                yield return line;
            }
        }
    }

    private static LineResult ParseHostLine(IocSnapshot.Builder builder, string line)
    {
        string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        return parts.Length == 2 && builder.AddHost(parts[1]) ? LineResult.Added : LineResult.Malformed;
    }

    // ----- MISP -----

    private static IocParseResult ParseMisp(string content)
    {
        var builder = new IocSnapshot.Builder();
        int malformed = 0, unsupported = 0;
        try
        {
            using var doc = JsonDocument.Parse(content, new JsonDocumentOptions { MaxDepth = 32 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("response", out var response) || response.ValueKind != JsonValueKind.Object
                || !response.TryGetProperty("Attribute", out var attributes) || attributes.ValueKind != JsonValueKind.Array)
            {
                return new IocParseResult(IocSnapshot.Empty, 0, 0, "Not a MISP restSearch response (missing response.Attribute array).");
            }

            foreach (var attribute in attributes.EnumerateArray())
            {
                if (attribute.ValueKind != JsonValueKind.Object
                    || !attribute.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String
                    || !attribute.TryGetProperty("value", out var value) || value.ValueKind != JsonValueKind.String)
                {
                    malformed++;
                    continue;
                }

                string typeText, valueText;
                try
                {
                    typeText = type.GetString()!;
                    valueText = value.GetString()!;
                }
                catch (InvalidOperationException)
                {
                    malformed++;   // e.g. an unpaired surrogate escape, which only fails when the string is decoded
                    continue;
                }

                switch (AddMispAttribute(builder, typeText, valueText))
                {
                    case LineResult.Malformed: malformed++; break;
                    case LineResult.Unsupported: unsupported++; break;
                }
            }
        }
        catch (JsonException ex)
        {
            return new IocParseResult(IocSnapshot.Empty, 0, 0, "Not valid JSON: " + ex.Message);
        }

        return Result(builder, malformed, unsupported);
    }

    private static LineResult AddMispAttribute(IocSnapshot.Builder b, string type, string value)
    {
        // "ip-dst|port" and "filename|sha256" carry two values; the indicator is on one side.
        string[] parts = value.Split('|');
        LineResult R(bool added) => added ? LineResult.Added : LineResult.Malformed;
        switch (type.ToLowerInvariant())
        {
            case "ip-src":
            case "ip-dst":
                return R(b.AddIp(value));
            case "ip-src|port":
            case "ip-dst|port":
                return R(b.AddIp(parts[0]));
            case "domain":
            case "hostname":
                return R(b.AddHost(value));
            case "domain|ip":
                // Both halves are indicators; the record is valid when at least the domain is.
                bool ip = parts.Length > 1 && b.AddIp(parts[1]);
                return R(b.AddHost(parts[0]) || ip);
            case "md5":
                return R(b.AddHash(value, IocType.Md5));
            case "sha1":
                return R(b.AddHash(value, IocType.Sha1));
            case "sha256":
                return R(b.AddHash(value, IocType.Sha256));
            case "filename|md5":
                return R(parts.Length == 2 && b.AddHash(parts[1], IocType.Md5));
            case "filename|sha1":
                return R(parts.Length == 2 && b.AddHash(parts[1], IocType.Sha1));
            case "filename|sha256":
                return R(parts.Length == 2 && b.AddHash(parts[1], IocType.Sha256));
            default:
                return LineResult.Unsupported;
        }
    }

    // ----- ThreatFox -----

    private static IocParseResult ParseThreatFox(string content)
    {
        var builder = new IocSnapshot.Builder();
        int malformed = 0, unsupported = 0;
        int valueColumn = 2, typeColumn = 3;   // the export's documented column order, used when no header line is present
        using var reader = new StringReader(content);
        string? raw;
        while ((raw = reader.ReadLine()) != null)
        {
            string line = raw.Trim().TrimStart('\uFEFF');
            if (line.Length == 0)
            {
                continue;
            }

            if (line[0] == '#')
            {
                // The export names its columns in a comment line: # "first_seen_utc", "ioc_id", "ioc_value", ...
                var header = SplitCsv(line.TrimStart('#', ' '));
                if (header != null)
                {
                    int v = header.FindIndex(h => h.Trim().Equals("ioc_value", StringComparison.OrdinalIgnoreCase));
                    int t = header.FindIndex(h => h.Trim().Equals("ioc_type", StringComparison.OrdinalIgnoreCase));
                    if (v >= 0 && t >= 0)
                    {
                        (valueColumn, typeColumn) = (v, t);
                    }
                }

                continue;
            }

            var fields = SplitCsv(line);
            if (fields == null || fields.Count <= Math.Max(valueColumn, typeColumn))
            {
                malformed++;
                continue;
            }

            string value = fields[valueColumn].Trim();
            switch (fields[typeColumn].Trim().ToLowerInvariant())
            {
                case "ip:port":
                    if (!builder.AddIp(StripPort(value))) malformed++;
                    break;
                case "domain":
                    if (!builder.AddHost(value)) malformed++;
                    break;
                case "md5_hash":
                    if (!builder.AddHash(value, IocType.Md5)) malformed++;
                    break;
                case "sha1_hash":
                    if (!builder.AddHash(value, IocType.Sha1)) malformed++;
                    break;
                case "sha256_hash":
                    if (!builder.AddHash(value, IocType.Sha256)) malformed++;
                    break;
                default:
                    unsupported++;
                    break;
            }
        }

        return Result(builder, malformed, unsupported);
    }

    /// <summary><c>1.2.3.4:443</c> and <c>[::1]:443</c> to the address; a value without a port is returned as is.</summary>
    private static string StripPort(string value)
    {
        if (value.StartsWith('['))
        {
            int close = value.IndexOf(']');
            return close > 0 ? value[1..close] : value;
        }

        int colon = value.IndexOf(':');
        return colon > 0 && colon == value.LastIndexOf(':') ? value[..colon] : value;
    }

    /// <summary>
    /// Splits one CSV line: fields are optionally double-quoted (<c>""</c> escapes a quote), with optional spaces
    /// around the separators. Null on an unterminated quote or text after a closing quote.
    /// </summary>
    internal static List<string>? SplitCsv(string line)
    {
        var fields = new List<string>();
        var sb = new StringBuilder();
        int i = 0;
        while (true)
        {
            while (i < line.Length && line[i] == ' ')
            {
                i++;
            }

            sb.Clear();
            if (i < line.Length && line[i] == '"')
            {
                i++;
                bool closed = false;
                while (i < line.Length)
                {
                    if (line[i] == '"')
                    {
                        if (i + 1 < line.Length && line[i + 1] == '"')
                        {
                            sb.Append('"');
                            i += 2;
                            continue;
                        }

                        i++;
                        closed = true;
                        break;
                    }

                    sb.Append(line[i++]);
                }

                if (!closed)
                {
                    return null;
                }

                while (i < line.Length && line[i] == ' ')
                {
                    i++;
                }

                if (i < line.Length && line[i] != ',')
                {
                    return null;
                }
            }
            else
            {
                while (i < line.Length && line[i] != ',')
                {
                    sb.Append(line[i++]);
                }
            }

            fields.Add(sb.ToString());
            if (i >= line.Length)
            {
                return fields;
            }

            i++;   // the comma
        }
    }
}

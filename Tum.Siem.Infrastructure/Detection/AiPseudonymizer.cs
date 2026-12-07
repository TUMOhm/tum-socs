// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Replaces identifiers in text sent to a model with stable tokens before it leaves the server: IP addresses
/// (<c>ip_…</c>), user principal names / e-mail addresses and <c>DOMAIN\user</c> accounts (<c>user_…</c>), and host
/// names the caller knows (<c>host_…</c>). A token is an HMAC of the value under a per-installation key, so the same
/// value always gets the same token (the model can still correlate) but tokens mean nothing elsewhere. The server keeps
/// the token-to-value map for one analysis and puts the real values back into the answer.
/// ponytail: free-text host names are only caught when the caller passes them as known values (the event's host and
/// agent); a generic hostname regex would also eat domains that are indicators of compromise.
/// </summary>
internal sealed partial class AiPseudonymizer
{
    private readonly byte[] _key;
    private readonly Dictionary<string, string> _originals = new(StringComparer.Ordinal);
    private readonly List<(string Value, string Token)> _known = new();

    public AiPseudonymizer(byte[] key)
    {
        if (key is not { Length: >= 32 })
        {
            throw new ArgumentException("The pseudonymization key must be at least 32 bytes.", nameof(key));
        }

        _key = key;
    }

    /// <summary>Token to original value, for this analysis only.</summary>
    public IReadOnlyDictionary<string, string> Map => _originals;

    [GeneratedRegex(@"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 200)]
    private static partial Regex UpnRegex();

    [GeneratedRegex(@"\b[A-Za-z][A-Za-z0-9-]{0,14}\\[A-Za-z0-9._$-]{1,64}", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 200)]
    private static partial Regex DomainAccountRegex();

    [GeneratedRegex(@"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 200)]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(@"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 200)]
    private static partial Regex Ipv6Regex();

    [GeneratedRegex(@"\b(?:ip|user|host)_[0-9a-f]{12}\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 200)]
    private static partial Regex TokenRegex();

    /// <summary>The token for <paramref name="value"/>; empty input stays empty.</summary>
    public string Token(string kind, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return value ?? string.Empty;
        }

        string normalized = value.Trim().ToLowerInvariant();
        byte[] mac = HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(kind + ":" + normalized));
        string token = kind + "_" + Convert.ToHexString(mac, 0, 6).ToLowerInvariant();
        _originals.TryAdd(token, value.Trim());
        return token;
    }

    /// <summary>A value that must be replaced wherever it appears in text (an event's host name, say).</summary>
    public void AddKnown(string kind, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value) && value.Trim().Length >= 2)
        {
            _known.Add((value.Trim(), Token(kind, value)));
        }
    }

    /// <summary>The token for a field that holds one identifier: an IP address, else treated as a host name.</summary>
    public string Field(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return value ?? string.Empty;
        }

        return IPAddress.TryParse(value.Trim(), out _) ? Token("ip", value) : Text(value);
    }

    /// <summary>Text with every recognised identifier replaced by its token.</summary>
    public string Text(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text ?? string.Empty;
        }

        try
        {
            // Longest known values first, so "web-01.corp" is not cut by "web-01".
            foreach (var (value, token) in _known.OrderByDescending(k => k.Value.Length))
            {
                text = text.Replace(value, token, StringComparison.OrdinalIgnoreCase);
            }

            text = UpnRegex().Replace(text, m => Token("user", m.Value));
            text = DomainAccountRegex().Replace(text, m => Token("user", m.Value));
            text = Ipv4Regex().Replace(text, m => Token("ip", m.Value));
            return Ipv6Regex().Replace(text, m => IPAddress.TryParse(m.Value, out _) ? Token("ip", m.Value) : m.Value);
        }
        catch (RegexMatchTimeoutException)
        {
            // Fail closed: text that could not be checked is not sent.
            throw new InvalidOperationException("Pseudonymization timed out; the text was not sent.");
        }
    }

    /// <summary>Puts the real values back for tokens this analysis created; other text is unchanged.</summary>
    public string Reidentify(string? text)
    {
        if (string.IsNullOrEmpty(text) || _originals.Count == 0)
        {
            return text ?? string.Empty;
        }

        return TokenRegex().Replace(text, m => _originals.TryGetValue(m.Value, out string? original) ? original : m.Value);
    }
}

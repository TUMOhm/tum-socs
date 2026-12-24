// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Frozen;
using System.Net;
using System.Net.Sockets;
using Tum.Siem.Application.Contracts.Detection;

namespace Tum.Siem.Infrastructure.ThreatIntel;

/// <summary>Normalises indicator and event values to the one spelling the snapshot stores.</summary>
public static class IocNormalizer
{
    private const int MaxDomainLength = 253;

    /// <summary>IPv4 or IPv6 literal in canonical form; IPv4-mapped IPv6 becomes IPv4. Rejects shorthand such as <c>1</c> and anything with a port, prefix or path.</summary>
    public static bool TryNormalizeIp(string? raw, out string ip)
    {
        ip = string.Empty;
        string? s = raw?.Trim();
        if (string.IsNullOrEmpty(s) || s.Length > 45)
        {
            return false;
        }

        // Only IPv6 has zones; an IPv4 literal with one fails the digits-and-dots check below.
        int zone = s.IndexOf('%');
        if (zone > 0 && s.AsSpan(0, zone).Contains(':'))
        {
            s = s[..zone];
        }

        // IPAddress.TryParse accepts "1" or "1.2" as IPv4; a feed or field holding those is not an address.
        bool v6 = s.Contains(':');
        if (!v6 && (s.Count(c => c == '.') != 3 || !s.All(c => char.IsAsciiDigit(c) || c == '.')))
        {
            return false;
        }

        if (!IPAddress.TryParse(s, out var addr) || (v6 && addr.AddressFamily != AddressFamily.InterNetworkV6))
        {
            return false;
        }

        if (addr.IsIPv4MappedToIPv6)
        {
            addr = addr.MapToIPv4();
        }

        ip = addr.ToString();
        return true;
    }

    /// <summary>Lowercase host name with the trailing dot stripped: letters, digits, <c>-</c> and <c>_</c> in non-empty labels,.</summary>
    public static bool TryNormalizeDomain(string? raw, out string domain)
    {
        domain = string.Empty;
        string s = (raw ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (s.Length == 0 || s.Length > MaxDomainLength)
        {
            return false;
        }

        int labelLength = 0;
        foreach (char c in s)
        {
            if (c == '.')
            {
                if (labelLength == 0)
                {
                    return false;
                }

                labelLength = 0;
            }
            else if (char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_')
            {
                labelLength++;
            }
            else
            {
                return false;
            }
        }

        if (labelLength == 0 || s.All(c => char.IsAsciiDigit(c) || c == '.'))
        {
            return false;   // an all-numeric name is a (malformed) address, never a domain
        }

        domain = s;
        return true;
    }

    /// <summary>Lowercase hex of exactly 32, 40 or 64 characters; the length decides the type.</summary>
    public static bool TryNormalizeHash(string? raw, out string hash, out IocType type)
    {
        hash = string.Empty;
        type = IocType.Sha256;
        string s = (raw ?? string.Empty).Trim().ToLowerInvariant();
        IocType? t = s.Length switch { 32 => IocType.Md5, 40 => IocType.Sha1, 64 => IocType.Sha256, _ => null };
        if (t is null || !s.All(c => char.IsAsciiHexDigit(c)))
        {
            return false;
        }

        hash = s;
        type = t.Value;
        return true;
    }

    /// <summary>The host of an absolute URL, or the text itself when it has no scheme (a bare host or address); null when neither.</summary>
    public static string? HostOf(string? urlOrHost)
    {
        string? s = urlOrHost?.Trim();
        if (string.IsNullOrEmpty(s) || s.Length > 2048)
        {
            return null;
        }

        if (s.Contains("://", StringComparison.Ordinal))
        {
            return Uri.TryCreate(s, UriKind.Absolute, out var uri) && uri.Host.Length > 0 ? uri.Host.Trim('[', ']') : null;
        }

        // No scheme: a bare host, possibly followed by a path, query or ":port" ("evil.com/x", "evil.com:8080").
        int end = s.IndexOfAny(['/', '?', '#']);
        if (end >= 0)
        {
            s = s[..end];
        }

        if (s.Length == 0)
        {
            return null;   // only a path or query, e.g. "/index.html"
        }

        if (s[0] == '[')
        {
            // "[2001:db8::1]" or "[2001:db8::1]:443"; only an IPv6 literal may be in brackets.
            int close = s.IndexOf(']');
            if (close < 0 || (close < s.Length - 1 && s[close + 1] != ':'))
            {
                return null;
            }

            string literal = s[1..close];
            return literal.Contains(':') && TryNormalizeIp(literal, out _) ? literal : null;
        }

        int colon = s.IndexOf(':');
        return colon > 0 && colon == s.LastIndexOf(':') ? s[..colon] : s;
    }
}

/// <summary>
/// The indicators of one feed at one point in time. Immutable: a sync builds a new one and swaps it in whole, so a
/// reader never sees a half-loaded feed.
/// </summary>
// ponytail: hash sets are exact and O(1); add a Bloom filter in front only when memory at multi-million indicators
// (roughly 100 B per hash entry) becomes the limit, not before.
public sealed class IocSnapshot
{
    public static readonly IocSnapshot Empty = new(
        FrozenSet<string>.Empty, FrozenSet<string>.Empty, FrozenSet<string>.Empty, FrozenSet<string>.Empty, FrozenSet<string>.Empty);

    private readonly FrozenSet<string> _ips, _domains, _md5, _sha1, _sha256;

    private IocSnapshot(FrozenSet<string> ips, FrozenSet<string> domains, FrozenSet<string> md5, FrozenSet<string> sha1, FrozenSet<string> sha256)
        => (_ips, _domains, _md5, _sha1, _sha256) = (ips, domains, md5, sha1, sha256);

    public int Count(IocType type) => Set(type).Count;

    public bool IsEmpty => Count(IocType.Ip) + Count(IocType.Domain) + Count(IocType.Md5) + Count(IocType.Sha1) + Count(IocType.Sha256) == 0;

    /// <summary>True when <paramref name="normalized"/> (already passed through <see cref="IocNormalizer"/>) is an indicator of <paramref name="type"/>.</summary>
    public bool Contains(IocType type, string normalized) => Set(type).Contains(normalized);

    /// <summary>
    /// The indicator domain that equals <paramref name="domain"/> or is one of its parents (indicator <c>evil.com</c>
    /// matches <c>a.b.evil.com</c>); a bare top-level label is never tried as a parent.
    /// </summary>
    public string? MatchDomain(string domain)
    {
        if (_domains.Count == 0)
        {
            return null;
        }

        if (_domains.Contains(domain))
        {
            return domain;
        }

        for (int dot = domain.IndexOf('.'); dot >= 0 && domain.IndexOf('.', dot + 1) >= 0; dot = domain.IndexOf('.', dot + 1))
        {
            string parent = domain[(dot + 1)..];
            if (_domains.Contains(parent))
            {
                return parent;
            }
        }

        return null;
    }

    private FrozenSet<string> Set(IocType type) => type switch
    {
        IocType.Ip => _ips,
        IocType.Domain => _domains,
        IocType.Md5 => _md5,
        IocType.Sha1 => _sha1,
        _ => _sha256
    };

    /// <summary>Collects indicators, normalising and validating each; <see cref="Build"/> freezes them.</summary>
    public sealed class Builder
    {
        private readonly HashSet<string> _ips = new(), _domains = new(StringComparer.Ordinal), _md5 = new(), _sha1 = new(), _sha256 = new();

        /// <summary>Adds an address; false (nothing added) when it is not one.</summary>
        public bool AddIp(string? raw)
        {
            if (!IocNormalizer.TryNormalizeIp(raw, out string ip))
            {
                return false;
            }

            _ips.Add(ip);
            return true;
        }

        public bool AddDomain(string? raw)
        {
            if (!IocNormalizer.TryNormalizeDomain(raw, out string domain))
            {
                return false;
            }

            _domains.Add(domain);
            return true;
        }

        /// <summary>Adds a host that may be a literal address or a name.</summary>
        public bool AddHost(string? raw) => AddIp(raw) || AddDomain(raw);

        /// <summary>Adds a hash of any supported length.</summary>
        public bool AddHash(string? raw)
        {
            if (!IocNormalizer.TryNormalizeHash(raw, out string hash, out var type))
            {
                return false;
            }

            (type switch { IocType.Md5 => _md5, IocType.Sha1 => _sha1, _ => _sha256 }).Add(hash);
            return true;
        }

        /// <summary>Adds a hash that must be of <paramref name="expected"/> type (e.g. a field named <c>md5</c>).</summary>
        public bool AddHash(string? raw, IocType expected)
            => IocNormalizer.TryNormalizeHash(raw, out _, out var type) && type == expected && AddHash(raw);

        public IocSnapshot Build() => new(
            _ips.ToFrozenSet(), _domains.ToFrozenSet(StringComparer.Ordinal), _md5.ToFrozenSet(), _sha1.ToFrozenSet(), _sha256.ToFrozenSet());
    }
}

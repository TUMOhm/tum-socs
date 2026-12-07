// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace Tum.Siem.Infrastructure.Operations.Syslog;

/// <summary>
/// The syslog mTLS trust material: client CA roots and, optionally, their CRLs. Both files are re-read when they change
/// (checked at most once a second), so a CA rotation or a new CRL takes effect without a restart. With a CRL configured,
/// revocation is fail-closed: a client is rejected when its issuer has no CRL, the CRL is past nextUpdate, or the serial
/// is listed. A file that stops parsing or verifying rejects every client until a good one replaces it.
/// </summary>
public sealed class ClientCertificateTrust
{
    /// <summary>One consistent view of the trust files, used for a whole handshake.</summary>
    public sealed record Snapshot(X509Certificate2Collection Roots, IReadOnlyDictionary<string, Crl>? Crls, string? Failure)
    {
        /// <summary>
        /// Revocation decision for a leaf whose chain to <see cref="Roots"/> already built. <paramref name="issuer"/> is
        /// the certificate that chain used to verify the leaf: the CRL must come from that issuer name and that key, so
        /// during a CA key rollover the old key's CRL never vouches for the new key's clients, and two CAs that share a
        /// key never use each other's CRL.
        /// </summary>
        public bool IsAllowed(X509Certificate2 leaf, X509Certificate2 issuer, DateTimeOffset now, out string reason)
        {
            if (Failure != null)
            {
                reason = Failure;
                return false;
            }

            if (Crls == null)
            {
                reason = "no CRL configured";
                return true;
            }

            if (!Crls.TryGetValue(KeyId(issuer), out var crl))
            {
                reason = $"no CRL signed by the key of issuer '{leaf.Issuer}'";
                return false;
            }

            if (crl.NextUpdate is { } next && now > next)
            {
                reason = $"CRL for '{leaf.Issuer}' expired at {next:O}";
                return false;
            }

            if (crl.RevokedSerials.Contains(NormalizeSerial(leaf.SerialNumber)))
            {
                reason = $"certificate {leaf.SerialNumber} is revoked";
                return false;
            }

            reason = "not revoked";
            return true;
        }
    }

    /// <summary>A parsed CRL whose signature verified against one of the configured roots.</summary>
    /// <param name="SignerKeyId">The verifying CA's key (<see cref="KeyId"/>).</param>
    public sealed record Crl(string SignerKeyId, DateTimeOffset ThisUpdate, DateTimeOffset? NextUpdate, IReadOnlySet<string> RevokedSerials);

    private readonly string _caPath;
    private readonly string? _crlPath;
    private readonly ILogger _logger;
    private readonly object _gate = new();
    private Snapshot _current;
    private (DateTime Ca, DateTime Crl) _stamps;
    private long _lastCheckTicks;

    /// <summary>Loads the files now; throws on a missing or invalid file, so start-up fails loudly.</summary>
    public ClientCertificateTrust(string caPath, string? crlPath, ILogger logger)
    {
        _caPath = caPath;
        _crlPath = string.IsNullOrWhiteSpace(crlPath) ? null : crlPath;
        _logger = logger;
        _stamps = Stamps();
        _current = Load(_caPath, _crlPath);
        _lastCheckTicks = Environment.TickCount64;
    }

    /// <summary>The current trust view, re-reading the files first if they changed.</summary>
    public Snapshot Current()
    {
        long now = Environment.TickCount64;
        if (now - Interlocked.Read(ref _lastCheckTicks) < 1000)
        {
            return Volatile.Read(ref _current);
        }

        lock (_gate)
        {
            _lastCheckTicks = now;
            var stamps = Stamps();
            if (stamps != _stamps)
            {
                _stamps = stamps;
                try
                {
                    _current = Load(_caPath, _crlPath);
                    _logger.LogInformation("Syslog client trust reloaded ({Roots} CA certificate(s), {Crls} CRL(s)).", _current.Roots.Count, _current.Crls?.Count ?? 0);
                }
                catch (Exception ex) when (ex is IOException or CryptographicException or AsnContentException or InvalidOperationException)
                {
                    _current = _current with { Failure = $"client trust files invalid: {ex.Message}" };
                    _logger.LogError("Syslog client trust reload failed; rejecting every TLS client until fixed: {Reason}", ex.Message);
                }
            }

            return _current;
        }
    }

    private (DateTime, DateTime) Stamps()
        => (File.GetLastWriteTimeUtc(_caPath), _crlPath == null ? default : File.GetLastWriteTimeUtc(_crlPath));

    private static Snapshot Load(string caPath, string? crlPath)
    {
        if (!File.Exists(caPath))
        {
            throw new InvalidOperationException("Siem:Syslog:TlsClientCaPath does not point to an existing CA file.");
        }

        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(caPath);
        if (roots.Count == 0)
        {
            throw new InvalidOperationException("Siem:Syslog:TlsClientCaPath contains no certificates.");
        }

        if (crlPath == null)
        {
            return new Snapshot(roots, null, null);
        }

        if (!File.Exists(crlPath))
        {
            throw new InvalidOperationException("Siem:Syslog:TlsClientCrlPath does not point to an existing CRL file.");
        }

        var crls = new Dictionary<string, Crl>(StringComparer.Ordinal);
        foreach (byte[] der in ReadCrlFile(crlPath))
        {
            var crl = ParseAndVerify(der, roots);
            if (!crls.TryGetValue(crl.SignerKeyId, out var existing) || crl.ThisUpdate > existing.ThisUpdate)
            {
                crls[crl.SignerKeyId] = crl;   // newest CRL per signing key
            }
        }

        if (crls.Count == 0)
        {
            throw new InvalidOperationException("Siem:Syslog:TlsClientCrlPath contains no CRLs.");
        }

        return new Snapshot(roots, crls, null);
    }

    /// <summary>PEM ("X509 CRL" blocks, any number) or a single DER CRL.</summary>
    private static IEnumerable<byte[]> ReadCrlFile(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        string text = System.Text.Encoding.ASCII.GetString(bytes);
        if (!text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            return new[] { bytes };
        }

        var result = new List<byte[]>();
        ReadOnlySpan<char> rest = text;
        while (PemEncoding.TryFind(rest, out PemFields fields))
        {
            if (rest[fields.Label].SequenceEqual("X509 CRL"))
            {
                result.Add(Convert.FromBase64String(rest[fields.Base64Data].ToString()));
            }

            rest = rest[fields.Location.End..];
        }

        // TryFind skips a block it cannot decode (bad Base64, missing END line) and moves on. A damaged CRL dropped
        // that way would leave an older CRL in charge and silently un-revoke certificates, so every block must parse.
        const string begin = "-----BEGIN X509 CRL-----";
        int declared = 0;
        for (int at = text.IndexOf(begin, StringComparison.Ordinal); at >= 0; at = text.IndexOf(begin, at + begin.Length, StringComparison.Ordinal))
        {
            declared++;
        }

        if (declared != result.Count)
        {
            throw new CryptographicException($"CRL file has {declared} X509 CRL block(s) but only {result.Count} could be read; refusing a partial load.");
        }

        return result;
    }

    /// <summary>Parses an RFC 5280 CertificateList and verifies its signature with the issuing root.</summary>
    public static Crl ParseAndVerify(byte[] der, X509Certificate2Collection roots)
    {
        var outer = new AsnReader(der, AsnEncodingRules.DER);
        var certList = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        ReadOnlyMemory<byte> tbsRaw = certList.ReadEncodedValue();
        string signatureOid = certList.ReadSequence().ReadObjectIdentifier();
        byte[] signature = certList.ReadBitString(out _);
        certList.ThrowIfNotEmpty();

        var tbs = new AsnReader(tbsRaw, AsnEncodingRules.DER).ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
        {
            tbs.ReadInteger();   // version v2
        }

        if (tbs.ReadSequence().ReadObjectIdentifier() != signatureOid)
        {
            throw new CryptographicException("CRL signature algorithm mismatch between tbsCertList and the outer signature.");
        }

        byte[] issuer = tbs.ReadEncodedValue().ToArray();
        DateTimeOffset thisUpdate = ReadTime(tbs);
        DateTimeOffset? nextUpdate = tbs.HasData && IsTime(tbs.PeekTag()) ? ReadTime(tbs) : null;
        var revoked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var entries = tbs.ReadSequence();
            while (entries.HasData)
            {
                var entry = entries.ReadSequence();
                revoked.Add(NormalizeSerial(Convert.ToHexString(entry.ReadIntegerBytes().Span)));
                ReadTime(entry);   // revocationDate
                if (entry.HasData)
                {
                    RejectUnsupportedExtensions(entry.ReadSequence(), "CRL entry");   // e.g. certificateIssuer (indirect CRL)
                }
            }
        }

        if (tbs.HasData)
        {
            RejectUnsupportedExtensions(tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)).ReadSequence(), "CRL");
        }

        tbs.ThrowIfNotEmpty();

        // A rolled-over CA can appear twice with the same name and different keys: the signer is whichever verifies.
        var candidates = roots.Where(r => r.SubjectName.RawData.AsSpan().SequenceEqual(issuer)).ToList();
        if (candidates.Count == 0)
        {
            throw new CryptographicException("CRL issuer is not one of the configured client CA certificates.");
        }

        var ca = candidates.FirstOrDefault(c => VerifySignature(c, signatureOid, tbsRaw.Span, signature))
            ?? throw new CryptographicException($"CRL signature does not verify with any configured '{candidates[0].Subject}' key.");
        return new Crl(KeyId(ca), thisUpdate, nextUpdate, revoked);
    }

    /// <summary>
    /// A CA's subject name plus the SHA-256 of its SubjectPublicKeyInfo. RFC 5280 scopes a CRL to its issuer name, and
    /// the key separates a rolled-over CA from its predecessor of the same name.
    /// </summary>
    public static string KeyId(X509Certificate2 certificate)
        => Convert.ToHexString(certificate.SubjectName.RawData) + "/" + Convert.ToHexString(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));

    /// <summary>
    /// RFC 5280 5.2/5.3: a CRL with an unrecognized critical extension must not be used for status. Delta CRLs are
    /// refused even if marked non-critical, since they list only changes: taken alone they would un-revoke certificates.
    /// Issuing-distribution-point scoping (a partitioned CRL) is critical and refused the same way.
    /// </summary>
    private static void RejectUnsupportedExtensions(AsnReader extensions, string where)
    {
        while (extensions.HasData)
        {
            var extension = extensions.ReadSequence();
            string oid = extension.ReadObjectIdentifier();
            bool critical = extension.HasData && extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && extension.ReadBoolean();
            if (oid == "2.5.29.27")
            {
                throw new CryptographicException("Delta CRLs are not supported; configure the complete CRL.");
            }

            if (critical)
            {
                throw new CryptographicException($"{where} has an unsupported critical extension {oid}.");
            }
        }
    }

    private static bool IsTime(Asn1Tag tag) => tag.HasSameClassAndValue(Asn1Tag.UtcTime) || tag.HasSameClassAndValue(Asn1Tag.GeneralizedTime);

    private static DateTimeOffset ReadTime(AsnReader reader)
        => reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();

    private static bool VerifySignature(X509Certificate2 ca, string oid, ReadOnlySpan<byte> data, byte[] signature)
    {
        (HashAlgorithmName hash, bool ecdsa) = oid switch
        {
            "1.2.840.113549.1.1.11" => (HashAlgorithmName.SHA256, false),
            "1.2.840.113549.1.1.12" => (HashAlgorithmName.SHA384, false),
            "1.2.840.113549.1.1.13" => (HashAlgorithmName.SHA512, false),
            "1.2.840.10045.4.3.2" => (HashAlgorithmName.SHA256, true),
            "1.2.840.10045.4.3.3" => (HashAlgorithmName.SHA384, true),
            "1.2.840.10045.4.3.4" => (HashAlgorithmName.SHA512, true),
            _ => throw new CryptographicException($"Unsupported CRL signature algorithm {oid} (use RSA PKCS#1 or ECDSA with SHA-256/384/512).")
        };

        // A candidate with the other key type is just not the signer (an RSA-to-ECDSA rollover lists both under one
        // name), so it does not verify; the caller moves on to the next candidate.
        if (ecdsa)
        {
            using var key = ca.GetECDsaPublicKey();
            return key != null && key.VerifyData(data, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
        }

        using var rsa = ca.GetRSAPublicKey();
        return rsa != null && rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1);
    }

    /// <summary>Big-endian hex without leading zero digits, so "00A1" (DER sign byte) and "A1" compare equal.</summary>
    private static string NormalizeSerial(string hex) => hex.TrimStart('0').ToUpperInvariant();
}

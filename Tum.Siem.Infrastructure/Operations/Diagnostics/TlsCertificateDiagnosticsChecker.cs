// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Operations.Syslog;

namespace Tum.Siem.Infrastructure.Operations.Diagnostics;

/// <summary>
/// Inspects configured TLS certificates (HTTPS, Syslog mTLS on 6514, and additional configured certificate files)
/// for expiry thresholds, SAN hostname coverage, and offline X.509 chain building, plus optional CRL verification.
/// Never reads private keys into output or exposes certificate passwords.
/// </summary>
public sealed class TlsCertificateDiagnosticsChecker
{
    public const string CategoryName = "tls";
    private const int MaxCrlBytes = 4 * 1024 * 1024;
    private const string SanExtensionOid = "2.5.29.17";
    private const string ServerAuthEku = "1.3.6.1.5.5.7.3.1";

    private static readonly Regex SafeIdRegex = new(
        @"[^a-zA-Z0-9_-]+",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private readonly DiagnosticsOptions _diagnosticsOptions;
    private readonly SiemServerOptions _siemOptions;
    private readonly SyslogListenerOptions? _syslogOptions;
    private readonly IHttpListenerInfoProvider? _httpListenerInfo;
    private readonly Func<HttpClient>? _crlHttpClientFactory;
    private readonly TimeProvider _timeProvider;

    /// <summary>The Syslog settings exist but could not be read: their absence here does not mean TLS is disabled.</summary>
    internal bool SyslogConfigurationUnreadable { get; set; }

    private bool SyslogTlsConfigured => _syslogOptions != null &&
        (_syslogOptions.TlsPort.HasValue || !string.IsNullOrWhiteSpace(_syslogOptions.TlsCertificatePath));

    public TlsCertificateDiagnosticsChecker(
        DiagnosticsOptions diagnosticsOptions,
        SiemServerOptions siemOptions,
        SyslogListenerOptions? syslogOptions = null,
        IHttpListenerInfoProvider? httpListenerInfo = null,
        Func<HttpClient>? crlHttpClientFactory = null,
        TimeProvider? timeProvider = null)
    {
        _diagnosticsOptions = diagnosticsOptions ?? throw new ArgumentNullException(nameof(diagnosticsOptions));
        _siemOptions = siemOptions ?? throw new ArgumentNullException(nameof(siemOptions));
        _syslogOptions = syslogOptions;
        _httpListenerInfo = httpListenerInfo;
        _crlHttpClientFactory = crlHttpClientFactory;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<IReadOnlyList<DiagnosticCheckResult>> RunAsync(CancellationToken cancellationToken)
    {
        var results = new List<DiagnosticCheckResult>();
        string defaultExpectedHost = ResolveDefaultExpectedHostName();

        // 1. HTTPS / Kestrel TLS certificates
        var httpCerts = _httpListenerInfo?.GetConfiguredHttpCertificates() ?? Array.Empty<ConfiguredTlsCertificateInfo>();
        if (httpCerts.Count == 0)
        {
            var urls = _httpListenerInfo?.GetConfiguredHttpUrls() ?? Array.Empty<string>();
            bool hasHttpsUrl = urls.Any(u => u.StartsWith("https://", StringComparison.OrdinalIgnoreCase));
            results.Add(new DiagnosticCheckResult
            {
                Id = "tls.https",
                Name = "HTTPS TLS Certificate",
                Category = CategoryName,
                Status = DiagnosticStatus.Warn,
                Message = hasHttpsUrl
                    ? "HTTPS binding configured without an explicit Kestrel certificate file path."
                    : "HTTPS TLS certificate is not configured; API is not bound with an explicit TLS certificate.",
                Remediation = "Configure Kestrel:Certificates:Default:Path (and KeyPath for PEM) with TUM_REQUIRE_TLS=true for production."
            });
        }
        else
        {
            var usedHttpsIds = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < httpCerts.Count; i++)
            {
                var cert = httpCerts[i];
                string id = httpCerts.Count == 1 ? "tls.https" : UniqueId($"tls.https.{SanitizeId(cert.Name, i)}", i, usedHttpsIds);
                string label = httpCerts.Count == 1 ? "HTTPS TLS Certificate" : $"HTTPS TLS Certificate ({cert.Name})";
                results.Add(InspectCertificate(
                    id,
                    label,
                    cert.CertificatePath,
                    cert.KeyPath,
                    cert.Password,
                    // Siem:Diagnostics:ExpectedHostName overrides the listening URL's host, as documented.
                    string.IsNullOrWhiteSpace(_diagnosticsOptions.ExpectedHostName)
                        ? cert.ExpectedHostName ?? defaultExpectedHost
                        : defaultExpectedHost,
                    _diagnosticsOptions.CustomCaBundlePath,
                    requirePrivateKey: true,
                    requireServerAuthEku: true));
            }
        }

        // 2. Syslog mTLS certificate (RFC 5425, port 6514)
        if (SyslogConfigurationUnreadable && _syslogOptions == null)
        {
            results.Add(new DiagnosticCheckResult
            {
                Id = "tls.syslog",
                Name = "Syslog mTLS Certificate (6514)",
                Category = CategoryName,
                Status = DiagnosticStatus.Warn,
                Message = "Syslog TLS is unverified: the Syslog settings cannot be read, so whether its listener is enabled is unknown.",
                Remediation = "Fix the invalid value under Siem:Syslog (see listeners.ports), then re-run diagnostics."
            });
        }
        else if (!SyslogTlsConfigured)
        {
            results.Add(new DiagnosticCheckResult
            {
                Id = "tls.syslog",
                Name = "Syslog mTLS Certificate (6514)",
                Category = CategoryName,
                Status = DiagnosticStatus.Skipped,
                Message = "Syslog TLS (RFC 5425) listener is not enabled.",
                Remediation = "Set Siem:Syslog:TlsPort (e.g. 6514), TlsCertificatePath, and TlsClientCaPath to enable mutual-TLS syslog."
            });
        }
        else
        {
            results.Add(InspectCertificate(
                "tls.syslog",
                "Syslog mTLS Certificate (6514)",
                _syslogOptions!.TlsCertificatePath,
                _syslogOptions.TlsCertificateKeyPath,
                // The listener ignores the password for PEM + key (no encrypted keys); it applies to PKCS#12 only.
                string.IsNullOrWhiteSpace(_syslogOptions.TlsCertificateKeyPath) ? _syslogOptions.TlsCertificatePassword : null,
                defaultExpectedHost,
                // The server certificate's trust anchor. TlsClientCaPath authenticates senders, not this certificate.
                _diagnosticsOptions.CustomCaBundlePath,
                requirePrivateKey: true));
        }

        // 3. Additional configured certificate files
        if (_diagnosticsOptions.AdditionalCertificates is { Count: > 0 } extras)
        {
            var usedExtraIds = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < extras.Count; i++)
            {
                var extra = extras[i];
                string label = string.IsNullOrWhiteSpace(extra.Name) ? $"Extra Certificate #{i + 1}" : extra.Name.Trim();
                results.Add(InspectCertificate(
                    UniqueId($"tls.cert.{SanitizeId(label, i)}", i, usedExtraIds),
                    $"TLS Certificate ({label})",
                    extra.Path,
                    extra.KeyPath,
                    extra.Password,
                    !string.IsNullOrWhiteSpace(extra.ExpectedHostName) ? extra.ExpectedHostName.Trim() : defaultExpectedHost,
                    !string.IsNullOrWhiteSpace(extra.CaBundlePath) ? extra.CaBundlePath : _diagnosticsOptions.CustomCaBundlePath,
                    requirePrivateKey: false));
            }
        }

        // 4. CRL check (only if a CRL path or URL is configured; else "skipped")
        results.Add(await CheckCrlsAsync(cancellationToken).ConfigureAwait(false));

        return results;
    }

    private DiagnosticCheckResult InspectCertificate(
        string id,
        string displayName,
        string? certPath,
        string? keyPath,
        string? password,
        string? expectedHostName,
        string? caBundlePath,
        bool requirePrivateKey,
        bool requireServerAuthEku = false)
    {
        var sw = Stopwatch.StartNew();

        if (string.IsNullOrWhiteSpace(certPath))
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = id,
                Name = displayName,
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = "Certificate path is configured as empty.",
                Remediation = "Provide a valid PEM or PKCS#12 certificate file path.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }

        if (!File.Exists(certPath))
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = id,
                Name = displayName,
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"Certificate file not found: '{Path.GetFileName(certPath)}'.",
                Remediation = "Mount or generate the TLS certificate file at the configured path.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }

        if (!string.IsNullOrWhiteSpace(keyPath) && !File.Exists(keyPath))
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = id,
                Name = displayName,
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"Private key file not found for certificate '{Path.GetFileName(certPath)}'.",
                Remediation = "Ensure the matching private key file exists at the configured KeyPath.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }

        X509Certificate2? leaf = null;
        var intermediates = new X509Certificate2Collection();
        try
        {
            (leaf, intermediates) = LoadCertificateChain(certPath, keyPath, password);
            if (leaf == null)
            {
                sw.Stop();
                return new DiagnosticCheckResult
                {
                    Id = id,
                    Name = displayName,
                    Category = CategoryName,
                    Status = DiagnosticStatus.Fail,
                    Message = $"Certificate file '{Path.GetFileName(certPath)}' contains no readable X.509 certificates.",
                    Remediation = "Replace the file with a valid PEM or PKCS#12 certificate.",
                    DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
                };
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            DateTimeOffset notBefore = new DateTimeOffset(leaf.NotBefore.ToUniversalTime(), TimeSpan.Zero);
            DateTimeOffset notAfter = new DateTimeOffset(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            double daysRemaining = (notAfter - now).TotalDays;

            int warnDays = Math.Max(1, _diagnosticsOptions.CertWarnDays);
            int failDays = Math.Clamp(_diagnosticsOptions.CertFailDays, 0, warnDays);

            bool hasFail = false;
            bool hasWarn = false;
            var issues = new List<string>();
            var remediations = new List<string>();

            // Check 0: Listener private key presence & usability
            if (requirePrivateKey && !leaf.HasPrivateKey)
            {
                hasFail = true;
                issues.Add("certificate has no usable private key");
                remediations.Add("Configure the matching private key file (KeyPath / TlsCertificateKeyPath) or use a PKCS#12 bundle containing the private key.");
            }

            // Kestrel refuses a certificate whose EKU extension excludes server authentication (no EKU is fine).
            var ekus = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToList();
            if (requireServerAuthEku && ekus.Count > 0 &&
                !ekus.Any(e => e.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == ServerAuthEku)))
            {
                hasFail = true;
                issues.Add("certificate does not permit server authentication");
                remediations.Add("Reissue the certificate with the serverAuth extended key usage.");
            }

            // Check 1: Expiry
            if (now < notBefore)
            {
                hasFail = true;
                issues.Add($"certificate is not valid until {notBefore:yyyy-MM-dd}");
                remediations.Add("Check system clock or reissue certificate with a valid NotBefore timestamp.");
            }
            else if (now >= notAfter)
            {
                hasFail = true;
                issues.Add($"certificate expired on {notAfter:yyyy-MM-dd}");
                remediations.Add("Renew and deploy a fresh TLS certificate immediately.");
            }
            else if (daysRemaining < failDays)
            {
                hasFail = true;
                issues.Add($"certificate expires in {daysRemaining.ToString("F1", CultureInfo.InvariantCulture)} day(s) (< {failDays}d critical threshold)");
                remediations.Add("Renew the TLS certificate immediately before expiry.");
            }
            else if (daysRemaining < warnDays)
            {
                hasWarn = true;
                issues.Add($"certificate expires in {daysRemaining.ToString("F1", CultureInfo.InvariantCulture)} day(s) (< {warnDays}d warning threshold)");
                remediations.Add("Schedule TLS certificate renewal before expiry.");
            }

            // Check 2: SAN hostname match
            bool sanMatch = true;
            if (!string.IsNullOrWhiteSpace(expectedHostName))
            {
                sanMatch = CertificateMatchesHost(leaf, expectedHostName);
                if (!sanMatch)
                {
                    hasFail = true;
                    issues.Add($"SAN does not include configured host '{expectedHostName}'");
                    remediations.Add($"Reissue certificate with DNS/IP Subject Alternative Name covering '{expectedHostName}'.");
                }
            }

            // Check 3: Offline chain building
            (bool chainValid, string? chainError) = VerifyChainOffline(leaf, intermediates, caBundlePath, now);
            if (!chainValid)
            {
                hasFail = true;
                issues.Add($"certificate chain failed to build ({chainError ?? "untrusted or incomplete chain"})");
                remediations.Add("Bundle intermediate CA certificates and configure a trusted CA bundle.");
            }

            sw.Stop();
            string status = hasFail ? DiagnosticStatus.Fail : hasWarn ? DiagnosticStatus.Warn : DiagnosticStatus.Pass;
            string message = status == DiagnosticStatus.Pass
                ? $"Certificate valid ({daysRemaining.ToString("F0", CultureInfo.InvariantCulture)}d remaining, SAN matches '{expectedHostName ?? "n/a"}', chain verified)."
                : string.Join("; ", issues) + ".";

            var details = new Dictionary<string, string>
            {
                ["subject"] = leaf.Subject,
                ["issuer"] = leaf.Issuer,
                ["thumbprint"] = leaf.Thumbprint,
                ["notAfterUtc"] = notAfter.ToString("O", CultureInfo.InvariantCulture),
                ["daysRemaining"] = Math.Round(daysRemaining, 1).ToString("F1", CultureInfo.InvariantCulture),
                ["sanMatch"] = sanMatch ? "true" : "false",
                ["chainValid"] = chainValid ? "true" : "false"
            };
            if (requirePrivateKey || !string.IsNullOrWhiteSpace(keyPath))
            {
                details["hasPrivateKey"] = leaf.HasPrivateKey ? "true" : "false";
            }

            if (!string.IsNullOrWhiteSpace(expectedHostName))
            {
                details["expectedHostName"] = expectedHostName;
            }

            return new DiagnosticCheckResult
            {
                Id = id,
                Name = displayName,
                Category = CategoryName,
                Status = status,
                Message = message,
                Remediation = remediations.Count > 0 ? string.Join(" ", remediations.Distinct(StringComparer.Ordinal)) : null,
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or IOException or UnauthorizedAccessException or FormatException)
        {
            sw.Stop();
            string reason = ex is ArgumentException || (ex is CryptographicException && !string.IsNullOrWhiteSpace(keyPath))
                ? "private key does not match or could not be loaded"
                : ex.GetType().Name;
            return new DiagnosticCheckResult
            {
                Id = id,
                Name = displayName,
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"Unable to load certificate '{Path.GetFileName(certPath)}' ({reason}).",
                Remediation = "Verify certificate format (PEM or PKCS#12), matching private key, file permissions, and certificate password configuration.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }
        finally
        {
            leaf?.Dispose();
            foreach (var intermediate in intermediates)
            {
                intermediate.Dispose();
            }
        }
    }

    private async Task<DiagnosticCheckResult> CheckCrlsAsync(CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var targets = new List<(string Location, bool IsSyslogCrl)>();

        if (!string.IsNullOrWhiteSpace(_syslogOptions?.TlsClientCrlPath))
        {
            // The listener hands this value to the file system as configured, so it is checked exactly as written.
            targets.Add((_syslogOptions.TlsClientCrlPath, true));
        }

        if (_diagnosticsOptions.CrlPathsOrUrls is { Count: > 0 } extraCrls)
        {
            foreach (string raw in extraCrls)
            {
                if (!string.IsNullOrWhiteSpace(raw) &&
                    !targets.Any(t => string.Equals(t.Location, raw.Trim(), StringComparison.Ordinal)))
                {
                    targets.Add((raw.Trim(), false));
                }
            }
        }

        // Syslog mutual TLS without a CRL never checks sender revocation (the listener does no online checks).
        // The listener loads the sender CA and CRL only when TlsPort is set; staged files without it are not a startup problem.
        bool syslogTrustWithoutCrl = _syslogOptions?.TlsPort.HasValue == true &&
            !string.IsNullOrWhiteSpace(_syslogOptions!.TlsClientCaPath) &&
            string.IsNullOrWhiteSpace(_syslogOptions.TlsClientCrlPath);
        const string SyslogNoCrlIssue = "Syslog mutual TLS trusts the senders' CA (TlsClientCaPath) but no TlsClientCrlPath is set, so revoked sender certificates are accepted";
        const string SyslogNoCrlRemediation = "Set Siem:Syslog:TlsClientCrlPath to a current CRL for every client-issuing CA in Siem:Syslog:TlsClientCaPath.";

        // The listener loads the sender CA before it binds and refuses to start if it is missing or empty,
        // whether or not a CRL is configured.
        string? senderCaProblem = syslogTrustWithoutCrl ? FindSyslogSenderCaProblem() : null;

        if (targets.Count == 0)
        {
            sw.Stop();
            string noCrlStatus = senderCaProblem != null
                ? DiagnosticStatus.Fail
                : syslogTrustWithoutCrl ? DiagnosticStatus.Warn : DiagnosticStatus.Skipped;
            return new DiagnosticCheckResult
            {
                Id = "tls.crl",
                Name = "TLS Certificate Revocation List (CRL)",
                Category = CategoryName,
                Status = noCrlStatus,
                Message = senderCaProblem != null
                    ? senderCaProblem + "; " + SyslogNoCrlIssue + "."
                    : syslogTrustWithoutCrl ? SyslogNoCrlIssue + "." : "No CRL path or URL is configured; CRL check skipped.",
                Remediation = senderCaProblem != null
                    ? "Point Siem:Syslog:TlsClientCaPath at an existing PEM file holding the senders' CA certificate(s); the Syslog listener refuses to start without it. " + SyslogNoCrlRemediation
                    : syslogTrustWithoutCrl ? SyslogNoCrlRemediation : null,
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        int warnHours = Math.Max(0, _diagnosticsOptions.CrlWarnHours);
        bool hasFail = false;
        bool hasWarn = false;
        int checkedCrls = 0;
        int unverifiedSignatureCrls = 0;
        var issues = new List<string>();
        var remediations = new List<string>();
        if (senderCaProblem != null)
        {
            hasFail = true;
            issues.Add(senderCaProblem);
            remediations.Add("Point Siem:Syslog:TlsClientCaPath at an existing PEM file holding the senders' CA certificate(s); the Syslog listener refuses to start without it.");
        }

        if (syslogTrustWithoutCrl)
        {
            // An unrelated CRL that passes says nothing about Syslog sender revocation.
            hasWarn = true;
            issues.Add(SyslogNoCrlIssue);
            remediations.Add(SyslogNoCrlRemediation);
        }

        foreach (var (location, isSyslogCrl) in targets)
        {
            bool isUrl = Uri.TryCreate(location, UriKind.Absolute, out var uri) &&
                         (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);
            string displayLocation = isUrl
                ? $"{uri!.Scheme}://{uri.Host}{(uri.IsDefaultPort ? string.Empty : ":" + uri.Port)}{uri.AbsolutePath}"
                : Path.GetFileName(location);

            if (isSyslogCrl && isUrl)
            {
                hasFail = true;
                issues.Add($"Syslog CRL '{displayLocation}' is a URL; the syslog listener requires a local file");
                remediations.Add("Set Siem:Syslog:TlsClientCrlPath to a local CRL file (URLs belong in Siem:Diagnostics:CrlPathsOrUrls).");
                continue;
            }

            try
            {
                byte[] bytes;
                if (isUrl)
                {
                    bytes = await FetchCrlUrlAsync(uri!, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    if (!File.Exists(location))
                    {
                        hasFail = true;
                        issues.Add($"CRL file '{displayLocation}' not found");
                        remediations.Add("Deploy a valid CRL file at the configured path.");
                        continue;
                    }

                    bytes = await File.ReadAllBytesAsync(location, cancellationToken).ConfigureAwait(false);
                }

                X509Certificate2Collection? roots = null;
                string? caPath = isSyslogCrl
                    ? _syslogOptions?.TlsClientCaPath
                    : _diagnosticsOptions.CustomCaBundlePath;

                if (isSyslogCrl)
                {
                    if (string.IsNullOrWhiteSpace(caPath) || !File.Exists(caPath))
                    {
                        hasFail = true;
                        issues.Add($"Syslog CRL '{displayLocation}' cannot be verified because Siem:Syslog:TlsClientCaPath is missing");
                        remediations.Add("Configure an existing PEM CA bundle in Siem:Syslog:TlsClientCaPath so CRL signatures can be verified.");
                        continue;
                    }

                    roots = new X509Certificate2Collection();
                    string caPem = await File.ReadAllTextAsync(caPath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
                    roots.ImportFromPem(caPem.TrimStart('\uFEFF'));
                    if (roots.Count == 0)
                    {
                        hasFail = true;
                        issues.Add($"Syslog CRL '{displayLocation}' cannot be verified because Siem:Syslog:TlsClientCaPath contains no certificates");
                        remediations.Add("Populate Siem:Syslog:TlsClientCaPath with the issuing CA certificate(s).");
                        continue;
                    }
                }
                else if (!string.IsNullOrWhiteSpace(caPath))
                {
                    if (!File.Exists(caPath))
                    {
                        hasFail = true;
                        issues.Add($"CRL '{displayLocation}' cannot be verified because CustomCaBundlePath '{Path.GetFileName(caPath)}' was not found");
                        remediations.Add("Configure a valid PEM CA bundle in Siem:Diagnostics:CustomCaBundlePath.");
                        continue;
                    }

                    roots = new X509Certificate2Collection();
                    string caPem = await File.ReadAllTextAsync(caPath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
                    roots.ImportFromPem(caPem.TrimStart('\uFEFF'));
                    if (roots.Count == 0)
                    {
                        hasFail = true;
                        issues.Add($"CRL '{displayLocation}' cannot be verified because CustomCaBundlePath contains no certificates");
                        remediations.Add("Populate Siem:Diagnostics:CustomCaBundlePath with the issuing CA certificate(s).");
                        continue;
                    }
                }

                try
                {
                    var derList = ExtractCrlDerBlocks(bytes);
                    if (derList.Count == 0)
                    {
                        hasFail = true;
                        issues.Add($"CRL '{displayLocation}' contains no X.509 CRL blocks");
                        remediations.Add("Publish a valid PEM or DER X.509 CRL.");
                        continue;
                    }

                    // Every block's signature is checked. For Syslog, only the CRL the listener actually uses (the newest
                    // per signing key, see ClientCertificateTrust) is held to its nextUpdate: a stale one it has replaced
                    // is not the operator's problem. A key whose only CRL is stale still fails.
                    var deadlines = new List<DateTimeOffset?>(derList.Count);
                    var inUse = new Dictionary<string, ClientCertificateTrust.Crl>(StringComparer.Ordinal);
                    foreach (byte[] der in derList)
                    {
                        if (roots is { Count: > 0 })
                        {
                            var verified = ClientCertificateTrust.ParseAndVerify(der, roots);
                            checkedCrls++;
                            if (!isSyslogCrl)
                            {
                                deadlines.Add(verified.NextUpdate);
                            }
                            else if (!inUse.TryGetValue(verified.SignerKeyId, out var existing) || verified.ThisUpdate > existing.ThisUpdate)
                            {
                                inUse[verified.SignerKeyId] = verified;
                            }
                        }
                        else
                        {
                            (_, DateTimeOffset? unverifiedNext) = ParseCrlTimestamps(der);
                            deadlines.Add(unverifiedNext);
                            unverifiedSignatureCrls++;
                            hasWarn = true;
                            issues.Add($"CRL '{displayLocation}' signature was not verified (no CustomCaBundlePath configured)");
                            remediations.Add("Configure Siem:Diagnostics:CustomCaBundlePath to cryptographically verify CRL signatures.");
                        }
                    }

                    deadlines.AddRange(inUse.Values.Select(c => c.NextUpdate));

                    // With a CRL configured the listener rejects every client whose issuer has no CRL of its own, so a
                    // trusted CA missing from the file is reported rather than read as "all current". A warning, not a
                    // failure: a CA that only issues intermediates never needs one here.
                    if (isSyslogCrl && roots is { Count: > 0 })
                    {
                        foreach (var trusted in roots)
                        {
                            if (!inUse.ContainsKey(ClientCertificateTrust.KeyId(trusted)))
                            {
                                hasWarn = true;
                                issues.Add($"Syslog CRL '{displayLocation}' has no CRL for trusted CA '{trusted.Subject}'; the listener rejects clients that CA issues");
                                remediations.Add("Add a current CRL for every client-issuing CA in Siem:Syslog:TlsClientCaPath to the Syslog CRL file.");
                            }
                        }
                    }
                    foreach (DateTimeOffset? nextUpdate in deadlines)
                    {
                        if (nextUpdate is { } next)
                        {
                            if (now >= next)
                            {
                                hasFail = true;
                                issues.Add($"CRL '{displayLocation}' expired at {next:O}");
                                remediations.Add("Publish a fresh CRL signed by the issuing CA.");
                            }
                            else if (warnHours > 0 && (next - now).TotalHours < warnHours)
                            {
                                hasWarn = true;
                                issues.Add($"CRL '{displayLocation}' expires in {(next - now).TotalHours.ToString("F1", CultureInfo.InvariantCulture)}h (< {warnHours}h threshold)");
                                remediations.Add("Refresh the CRL before its nextUpdate deadline.");
                            }
                        }
                    }
                }
                finally
                {
                    if (roots != null)
                    {
                        foreach (var r in roots)
                        {
                            r.Dispose();
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                hasFail = true;
                issues.Add($"CRL '{displayLocation}' check failed ({ex.GetType().Name})");
                remediations.Add("Verify CRL reachability, file format (PEM/DER), and issuing CA signature.");
            }
        }

        sw.Stop();
        string status = hasFail ? DiagnosticStatus.Fail : hasWarn ? DiagnosticStatus.Warn : DiagnosticStatus.Pass;
        string message = status == DiagnosticStatus.Pass
            ? $"Verified {checkedCrls} CRL(s) across {targets.Count} configured source(s); all current."
            : string.Join("; ", issues) + ".";

        var details = new Dictionary<string, string>
        {
            ["sourcesConfigured"] = targets.Count.ToString(CultureInfo.InvariantCulture),
            ["crlsVerified"] = checkedCrls.ToString(CultureInfo.InvariantCulture)
        };
        if (unverifiedSignatureCrls > 0)
        {
            details["crlsSignatureUnverified"] = unverifiedSignatureCrls.ToString(CultureInfo.InvariantCulture);
        }

        return new DiagnosticCheckResult
        {
            Id = "tls.crl",
            Name = "TLS Certificate Revocation List (CRL)",
            Category = CategoryName,
            Status = status,
            Message = message,
            Remediation = remediations.Count > 0 ? string.Join(" ", remediations.Distinct(StringComparer.Ordinal)) : null,
            DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
            Details = details
        };
    }

    private async Task<byte[]> FetchCrlUrlAsync(Uri uri, CancellationToken cancellationToken)
    {
        TimeSpan timeout = TimeSpan.FromSeconds(Math.Clamp(_diagnosticsOptions.ProbeTimeoutSeconds, 1, 30));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);

        HttpClient client = _crlHttpClientFactory != null
            ? _crlHttpClientFactory()
            : throw new InvalidOperationException("HTTP client factory is not configured for remote CRL retrieval.");

        using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        await using Stream stream = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cts.Token).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > MaxCrlBytes)
            {
                throw new InvalidDataException("Remote CRL response exceeded maximum size.");
            }

            await ms.WriteAsync(buffer.AsMemory(0, read), cts.Token).ConfigureAwait(false);
        }

        return ms.ToArray();
    }

    private static (X509Certificate2? Leaf, X509Certificate2Collection Intermediates) LoadCertificateChain(
        string path,
        string? keyPath,
        string? password)
    {
        var intermediates = new X509Certificate2Collection();

        // Explicit PEM private key: validate that the key parses and cryptographically matches the certificate.
        if (!string.IsNullOrWhiteSpace(keyPath))
        {
            X509Certificate2 leafWithKey = string.IsNullOrEmpty(password)
                ? X509Certificate2.CreateFromPemFile(path, keyPath)
                : X509Certificate2.CreateFromEncryptedPemFile(path, password, keyPath);

            try
            {
                string certText = File.ReadAllText(path, Encoding.UTF8).TrimStart('\uFEFF');
                var bundle = new X509Certificate2Collection();
                bundle.ImportFromPem(certText);
                foreach (var cert in bundle)
                {
                    if (!string.Equals(cert.Thumbprint, leafWithKey.Thumbprint, StringComparison.OrdinalIgnoreCase))
                    {
                        intermediates.Add(cert);
                    }
                    else
                    {
                        cert.Dispose();
                    }
                }

                return (leafWithKey, intermediates);
            }
            catch
            {
                leafWithKey.Dispose();
                foreach (var intermediate in intermediates)
                {
                    intermediate.Dispose();
                }

                throw;
            }
        }

        // By content as well as by name: the listener loads any file with its password when no key path is set, so a
        // PKCS#12 named server.cert works there and must be opened with the password here too.
        byte[] rawBytes = File.ReadAllBytes(path);
        bool isPkcs12 = path.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase) ||
                        path.EndsWith(".p12", StringComparison.OrdinalIgnoreCase) ||
                        X509Certificate2.GetCertContentType(rawBytes) == X509ContentType.Pkcs12;

        if (isPkcs12)
        {
            var collection = new X509Certificate2Collection();
            collection.Import(rawBytes, password, X509KeyStorageFlags.EphemeralKeySet);
            if (collection.Count == 0)
            {
                return (null, intermediates);
            }

            X509Certificate2? leaf = null;
            foreach (var cert in collection)
            {
                bool isCa = cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(bc => bc.CertificateAuthority);
                if (leaf == null && !isCa)
                {
                    leaf = cert;
                }
                else
                {
                    intermediates.Add(cert);
                }
            }

            if (leaf == null)
            {
                leaf = intermediates[0];
                intermediates.RemoveAt(0);
            }

            return (leaf, intermediates);
        }

        string text = Encoding.UTF8.GetString(rawBytes).TrimStart('\uFEFF');
        if (text.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
        {
            var collection = new X509Certificate2Collection();
            collection.ImportFromPem(text);
            if (collection.Count == 0)
            {
                return (null, intermediates);
            }

            var leaf = collection[0];
            for (int i = 1; i < collection.Count; i++)
            {
                intermediates.Add(collection[i]);
            }

            return (leaf, intermediates);
        }

        return (new X509Certificate2(rawBytes), intermediates);
    }

    private static (bool Valid, string? Error) VerifyChainOffline(
        X509Certificate2 leaf,
        X509Certificate2Collection intermediates,
        string? caBundlePath,
        DateTimeOffset verificationTimeUtc)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = verificationTimeUtc.UtcDateTime;
        chain.ChainPolicy.ExtraStore.AddRange(intermediates);

        X509Certificate2Collection? customRoots = null;
        if (!string.IsNullOrWhiteSpace(caBundlePath))
        {
            if (!File.Exists(caBundlePath))
            {
                return (false, $"configured CA bundle '{Path.GetFileName(caBundlePath)}' not found");
            }

            customRoots = new X509Certificate2Collection();
            string caPem = File.ReadAllText(caBundlePath, Encoding.UTF8).TrimStart('\uFEFF');
            customRoots.ImportFromPem(caPem);
            if (customRoots.Count == 0)
            {
                return (false, "configured CA bundle contains no certificates");
            }

            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(customRoots);
        }

        try
        {
            bool built = chain.Build(leaf);
            if (built)
            {
                return (true, null);
            }

            var flags = chain.ChainStatus
                .Where(s => s.Status != X509ChainStatusFlags.NoError)
                .Select(s => s.Status.ToString())
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            return (false, flags.Length > 0 ? string.Join(", ", flags) : "chain validation failed");
        }
        finally
        {
            if (customRoots != null)
            {
                foreach (var root in customRoots)
                {
                    root.Dispose();
                }
            }
        }
    }

    public static bool CertificateMatchesHost(X509Certificate2 certificate, string expectedHost)
    {
        if (string.IsNullOrWhiteSpace(expectedHost))
        {
            return true;
        }

        string normalized = expectedHost.Trim().Trim('[', ']');
        bool expectedIsIp = IPAddress.TryParse(normalized, out IPAddress? expectedIp);

        var sanExt = certificate.Extensions[SanExtensionOid] as X509SubjectAlternativeNameExtension;
        if (sanExt == null)
        {
            // Fallback: reconstruct X509SubjectAlternativeNameExtension if platform returned raw X509Extension
            var rawExt = certificate.Extensions[SanExtensionOid];
            if (rawExt != null)
            {
                sanExt = new X509SubjectAlternativeNameExtension(rawExt.RawData, rawExt.Critical);
            }
        }

        if (sanExt == null)
        {
            return false;
        }

        if (expectedIsIp && expectedIp != null)
        {
            foreach (var ip in sanExt.EnumerateIPAddresses())
            {
                if (ip.Equals(expectedIp))
                {
                    return true;
                }
            }

            return false;
        }

        foreach (string dns in sanExt.EnumerateDnsNames())
        {
            if (MatchesDnsPattern(dns, normalized))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesDnsPattern(string pattern, string host)
    {
        if (string.Equals(pattern, host, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Single-label wildcard match per RFC 6125 (*.example.com matches a.example.com, not a.b.example.com).
        if (pattern.StartsWith("*.", StringComparison.Ordinal) && pattern.Length > 2)
        {
            string suffix = pattern[1..]; // ".example.com"
            if (host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                string prefix = host[..^suffix.Length];
                return prefix.Length > 0 && !prefix.Contains('.', StringComparison.Ordinal);
            }
        }

        return false;
    }

    private static List<byte[]> ExtractCrlDerBlocks(byte[] bytes)
    {
        string text = Encoding.UTF8.GetString(bytes).TrimStart('\uFEFF');
        if (!text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            return [bytes];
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

        return result;
    }

    private static (DateTimeOffset ThisUpdate, DateTimeOffset? NextUpdate) ParseCrlTimestamps(byte[] der)
    {
        var outer = new AsnReader(der, AsnEncodingRules.DER);
        var certList = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        ReadOnlyMemory<byte> tbsRaw = certList.ReadEncodedValue();

        var tbs = new AsnReader(tbsRaw, AsnEncodingRules.DER).ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
        {
            tbs.ReadInteger(); // optional version
        }

        tbs.ReadSequence();      // signature algorithm
        tbs.ReadEncodedValue();  // issuer

        DateTimeOffset thisUpdate = ReadAsnTime(tbs);
        DateTimeOffset? nextUpdate = tbs.HasData &&
            (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) || tbs.PeekTag().HasSameClassAndValue(Asn1Tag.GeneralizedTime))
            ? ReadAsnTime(tbs)
            : null;
        return (thisUpdate, nextUpdate);
    }

    private static DateTimeOffset ReadAsnTime(AsnReader reader)
        => reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();

    private string ResolveDefaultExpectedHostName()
    {
        if (!string.IsNullOrWhiteSpace(_diagnosticsOptions.ExpectedHostName))
        {
            return _diagnosticsOptions.ExpectedHostName.Trim();
        }

        if (!string.IsNullOrWhiteSpace(_siemOptions.PublicBaseUrl) &&
            Uri.TryCreate(_siemOptions.PublicBaseUrl.Trim(), UriKind.Absolute, out var publicUri) &&
            !IsWildcardHost(publicUri.Host))
        {
            return publicUri.Host;
        }

        var urls = _httpListenerInfo?.GetConfiguredHttpUrls() ?? Array.Empty<string>();
        foreach (string rawUrl in urls)
        {
            if (Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) && !IsWildcardHost(uri.Host))
            {
                return uri.Host;
            }
        }

        return Dns.GetHostName();
    }

    private static bool IsWildcardHost(string host)
        => string.IsNullOrWhiteSpace(host) ||
           host is "*" or "+" or "0.0.0.0" or "::" or "[::]";

    private string? FindSyslogSenderCaProblem()
    {
        // As written, like the listener: a padded path is a different path.
        string caPath = _syslogOptions!.TlsClientCaPath!;
        try
        {
            if (!File.Exists(caPath))
            {
                return $"Siem:Syslog:TlsClientCaPath '{Path.GetFileName(caPath)}' does not exist, so the Syslog TLS listener will refuse to start";
            }

            var roots = new X509Certificate2Collection();
            roots.ImportFromPem(File.ReadAllText(caPath, Encoding.UTF8).TrimStart('\uFEFF'));
            return roots.Count == 0
                ? $"Siem:Syslog:TlsClientCaPath '{Path.GetFileName(caPath)}' contains no certificates, so the Syslog TLS listener will refuse to start"
                : null;
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            return $"Siem:Syslog:TlsClientCaPath '{Path.GetFileName(caPath)}' cannot be read as PEM ({ex.GetType().Name}), so the Syslog TLS listener will refuse to start";
        }
    }

    // Names that normalize to the same id (for example "Lab CA" and "Lab-CA") get a positional suffix, stable for a given configuration order.
    private static string UniqueId(string baseId, int index, HashSet<string> used)
    {
        string id = baseId;
        if (!used.Add(id))
        {
            id = $"{baseId}-{(index + 1).ToString(CultureInfo.InvariantCulture)}";
            int n = index + 1;
            while (!used.Add(id))
            {
                id = $"{baseId}-{(++n).ToString(CultureInfo.InvariantCulture)}";
            }
        }

        return id;
    }

    private static string SanitizeId(string value, int index)
    {
        string cleaned = SafeIdRegex.Replace(value.Trim().ToLowerInvariant(), "-").Trim('-');
        return string.IsNullOrEmpty(cleaned) ? index.ToString(CultureInfo.InvariantCulture) : cleaned;
    }
}

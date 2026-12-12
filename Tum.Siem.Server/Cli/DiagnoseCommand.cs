// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Serialization;

namespace Tum.Siem.Server.Cli;

/// <summary>
/// One-command appliance self-diagnostics CLI:
/// <c>dotnet Tum.Siem.Server.dll --diagnose [--json] [--url &lt;base-url&gt;] [--ca-cert &lt;pem&gt;] [--cert-sha256 &lt;hex&gt;]</c>.
/// Runs local offline diagnostics directly (without starting the web host) or queries a running server's
/// <c>GET /api/diagnostics</c> endpoint when <c>--url</c> (or <c>TUM_SIEM_DIAGNOSE_URL</c>) is supplied.
/// Exit codes: 0 when all checks pass or warn only; 1 when any check fails or remote check fails; 2 on usage error.
/// </summary>
public static class DiagnoseCommand
{
    public const string FlagName = "--diagnose";
    public const string SubcommandName = "diagnose";
    public const string UrlEnvVar = "TUM_SIEM_DIAGNOSE_URL";
    public const string TokenEnvVar = "TUM_SIEM_TOKEN";
    private const string ServerAuthEku = "1.3.6.1.5.5.7.3.1";

    private static readonly JsonSerializerOptions IndentedWebJson = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private const string Usage = """
        Usage:
          dotnet Tum.Siem.Server.dll --diagnose [--json] [--url <base-url>] [--ca-cert <pem>] [--cert-sha256 <hex>]

        Options:
          --json                Print machine-readable JSON report instead of the human summary table.
          --url <base-url>      Query a running appliance's GET /api/diagnostics endpoint (or set TUM_SIEM_DIAGNOSE_URL).
                                Supply an admin bearer token in the TUM_SIEM_TOKEN environment variable (HTTPS only).
          --ca-cert <pem>       Trust a custom CA certificate bundle (PEM) when authenticating an HTTPS --url target.
          --cert-sha256 <hex>   Pin the exact SHA-256 fingerprint (64 hex chars) of the HTTPS server certificate.
          -h, --help            Show this help message.

        Exit codes:
          0  All checks passed (warnings allowed)
          1  One or more checks failed, or the remote endpoint could not be queried
          2  Invalid command-line arguments
        """;

    public static bool IsInvocation(string[] args)
        => args.Length > 0 &&
           (string.Equals(args[0], FlagName, StringComparison.Ordinal) ||
            string.Equals(args[0], SubcommandName, StringComparison.Ordinal));

    public static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        Func<CancellationToken, Task<DiagnosticsReport>>? localRunner = null,
        HttpClient? remoteHttpClient = null,
        Func<string, string?>? getEnvironmentVariable = null,
        CancellationToken cancellationToken = default)
    {
        Func<string, string?> env = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        bool asJson = false;
        string? remoteUrl = env(UrlEnvVar);
        string? caCertPath = null;
        string? certSha256Raw = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--json":
                    asJson = true;
                    break;
                case "--url" when i + 1 < args.Length:
                    remoteUrl = args[++i];
                    if (string.IsNullOrWhiteSpace(remoteUrl))
                    {
                        // e.g. --url "$UNSET": never fall back to a local run that looks like the remote appliance is healthy.
                        await stderr.WriteLineAsync("Invalid --url: the value is empty.").ConfigureAwait(false);
                        return 2;
                    }

                    break;
                case "--ca-cert" when i + 1 < args.Length:
                    caCertPath = args[++i];
                    if (string.IsNullOrWhiteSpace(caCertPath))
                    {
                        // e.g. --ca-cert "$UNSET": an empty path must not read as "no CA given" and fall through to a local run.
                        await stderr.WriteLineAsync("Invalid --ca-cert: the value is empty.").ConfigureAwait(false);
                        return 2;
                    }

                    break;
                case "--cert-sha256" when i + 1 < args.Length:
                    certSha256Raw = args[++i];
                    break;
                case "--insecure":
                    await stderr.WriteLineAsync(
                        "--insecure is not supported because it disables TLS peer authentication. " +
                        "Use --ca-cert <pem> or --cert-sha256 <hex> to authenticate a self-signed or private-CA appliance.").ConfigureAwait(false);
                    return 2;
                case "-h":
                case "--help":
                    await stdout.WriteLineAsync(Usage).ConfigureAwait(false);
                    return 0;
                default:
                    await stderr.WriteLineAsync($"Unknown or incomplete argument '{args[i]}'.{Environment.NewLine}{Usage}").ConfigureAwait(false);
                    return 2;
            }
        }

        byte[]? pinnedSha256 = null;
        if (certSha256Raw != null)
        {
            // Present but empty (e.g. --cert-sha256 "$UNSET") is a usage error, never a silently skipped pin.
            if (!TryParseSha256Fingerprint(certSha256Raw, out pinnedSha256))
            {
                await stderr.WriteLineAsync("Invalid --cert-sha256 value. Expected 64 hexadecimal characters (32-byte SHA-256 fingerprint).").ConfigureAwait(false);
                return 2;
            }
        }

        // A pin or CA authenticates a remote HTTPS appliance. Without one, a local run (or an http:// URL that never uses
        // them) could exit 0 although the peer the caller meant to check was never checked.
        if ((pinnedSha256 != null || !string.IsNullOrWhiteSpace(caCertPath)) &&
            (string.IsNullOrWhiteSpace(remoteUrl) ||
             !Uri.TryCreate(remoteUrl.Trim(), UriKind.Absolute, out var trustTarget) ||
             trustTarget.Scheme != Uri.UriSchemeHttps))
        {
            await stderr.WriteLineAsync(
                $"--cert-sha256 and --ca-cert authenticate a remote appliance: set --url or {UrlEnvVar} to an https:// URL.").ConfigureAwait(false);
            return 2;
        }

        DiagnosticsReport report;
        if (!string.IsNullOrWhiteSpace(remoteUrl))
        {
            if (!Uri.TryCreate(remoteUrl.Trim(), UriKind.Absolute, out var baseUri) ||
                (baseUri.Scheme != Uri.UriSchemeHttp && baseUri.Scheme != Uri.UriSchemeHttps))
            {
                await stderr.WriteLineAsync($"Invalid --url '{remoteUrl}'. Expected an absolute http:// or https:// URL.").ConfigureAwait(false);
                return 2;
            }

            try
            {
                report = await FetchRemoteReportAsync(
                    baseUri,
                    caCertPath,
                    pinnedSha256,
                    env(TokenEnvVar),
                    remoteHttpClient,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                await stderr.WriteLineAsync($"Failed to query remote diagnostics endpoint: {ex.Message}").ConfigureAwait(false);
                return 1;
            }
        }
        else
        {
            try
            {
                report = localRunner != null
                    ? await localRunner(cancellationToken).ConfigureAwait(false)
                    : await RunLocalDiagnosticsAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                await stderr.WriteLineAsync($"Local diagnostics execution failed: {ex.Message}").ConfigureAwait(false);
                return 1;
            }
        }

        if (asJson)
        {
            await stdout.WriteLineAsync(ServerAotJson.Serialize(report, IndentedWebJson)).ConfigureAwait(false);
        }
        else
        {
            await WriteHumanTableAsync(report, stdout).ConfigureAwait(false);
        }

        bool hasFailedCheck = report.Checks.Any(c => string.Equals(c.Status, DiagnosticStatus.Fail, StringComparison.OrdinalIgnoreCase));
        return hasFailedCheck ||
               report.Summary.FailCount > 0 ||
               string.Equals(report.OverallStatus, DiagnosticStatus.Fail, StringComparison.OrdinalIgnoreCase)
            ? 1
            : 0;
    }

    public static async Task<DiagnosticsReport> RunLocalDiagnosticsAsync(
        Action<IConfigurationBuilder>? configureConfiguration = null,
        CancellationToken cancellationToken = default)
    {
        var builder = WebApplication.CreateBuilder(Array.Empty<string>());
        builder.Logging.ClearProviders();
        configureConfiguration?.Invoke(builder.Configuration);
        builder.Services.AddSiemInfrastructure(builder.Configuration, offlineDiagnostics: true);

        await using var app = builder.Build();
        var service = app.Services.GetRequiredService<IApplianceDiagnosticsService>();
        return await service.RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<DiagnosticsReport> FetchRemoteReportAsync(
        Uri baseUri,
        string? caCertPath,
        byte[]? pinnedSha256,
        string? rawToken,
        HttpClient? injectedClient,
        CancellationToken cancellationToken)
    {
        string? token = string.IsNullOrWhiteSpace(rawToken) ? null : rawToken.Trim();
        if (token != null && baseUri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException(
                $"Refusing to send {TokenEnvVar} over unencrypted http://. " +
                "Use an https:// URL (with --ca-cert or --cert-sha256 for self-signed certificates).");
        }

        bool ownsClient = injectedClient == null;
        X509Certificate2Collection? customRoots = null;
        HttpClient? ownedClient = null;
        HttpClient client;

        try
        {
            if (injectedClient != null)
            {
                client = injectedClient;
            }
            else
            {
                var handler = new HttpClientHandler
                {
                    AllowAutoRedirect = false
                };

                if (!string.IsNullOrWhiteSpace(caCertPath))
                {
                    customRoots = await LoadCustomCaRootsAsync(caCertPath.Trim(), cancellationToken).ConfigureAwait(false);
                }

                if (customRoots != null || pinnedSha256 != null)
                {
                    X509Certificate2Collection? rootsForCallback = customRoots;
                    byte[]? pinForCallback = pinnedSha256;
                    handler.ServerCertificateCustomValidationCallback = (_, cert, serverChain, sslPolicyErrors)
                        => ValidateServerCertificate(cert, serverChain, sslPolicyErrors, rootsForCallback, pinForCallback);
                }

                ownedClient = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
                client = ownedClient;
            }

            // The suffix goes on the path, not the end of the string: a query or fragment must not swallow it.
            var endpointBuilder = new UriBuilder(baseUri) { Fragment = string.Empty };
            string endpointPath = endpointBuilder.Path.TrimEnd('/');
            endpointBuilder.Path = endpointPath.EndsWith("/api/diagnostics", StringComparison.OrdinalIgnoreCase)
                ? endpointPath
                : endpointPath + "/api/diagnostics";
            string endpoint = endpointBuilder.Uri.AbsoluteUri;

            using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            if (token != null && baseUri.Scheme == Uri.UriSchemeHttps)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }

            using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidOperationException($"HTTP {(int)response.StatusCode} {response.ReasonPhrase}");
            }

            string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            var report = ServerAotJson.Deserialize<DiagnosticsReport>(body, IndentedWebJson);
            return ValidateRemoteReport(report);
        }
        finally
        {
            if (ownsClient)
            {
                ownedClient?.Dispose();
            }

            if (customRoots != null)
            {
                foreach (var root in customRoots)
                {
                    root.Dispose();
                }
            }
        }
    }

    public static bool ValidateServerCertificate(
        X509Certificate2? certificate,
        X509Chain? serverChain,
        SslPolicyErrors sslPolicyErrors,
        X509Certificate2Collection? customRoots,
        byte[]? pinnedSha256)
    {
        if (certificate == null)
        {
            return false;
        }

        if (pinnedSha256 != null)
        {
            byte[] actualHash = certificate.GetCertHash(HashAlgorithmName.SHA256);
            if (!CryptographicOperations.FixedTimeEquals(actualHash, pinnedSha256))
            {
                return false;
            }
        }

        if (customRoots != null)
        {
            if ((sslPolicyErrors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
            {
                return false;
            }

            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(customRoots);
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthEku));

            if (serverChain != null)
            {
                foreach (var element in serverChain.ChainElements)
                {
                    if (!string.Equals(element.Certificate.Thumbprint, certificate.Thumbprint, StringComparison.OrdinalIgnoreCase))
                    {
                        chain.ChainPolicy.ExtraStore.Add(element.Certificate);
                    }
                }
            }

            if (!chain.Build(certificate))
            {
                return false;
            }
        }

        return pinnedSha256 != null || customRoots != null;
    }

    public static bool TryParseSha256Fingerprint(string raw, out byte[]? digest)
    {
        digest = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var sb = new StringBuilder(64);
        foreach (char c in raw)
        {
            if (c is ':' or '-' or ' ' or '\t')
            {
                continue;
            }

            sb.Append(c);
        }

        string hex = sb.ToString();
        if (hex.Length != 64)
        {
            return false;
        }

        try
        {
            digest = Convert.FromHexString(hex);
            return digest.Length == 32;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static async Task<X509Certificate2Collection> LoadCustomCaRootsAsync(string path, CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"CA certificate bundle not found: '{Path.GetFileName(path)}'.");
        }

        string pem = (await File.ReadAllTextAsync(path, Encoding.UTF8, cancellationToken).ConfigureAwait(false)).TrimStart('\uFEFF');
        var roots = new X509Certificate2Collection();
        roots.ImportFromPem(pem);
        if (roots.Count == 0)
        {
            throw new InvalidDataException($"CA certificate bundle '{Path.GetFileName(path)}' contains no readable X.509 certificates.");
        }

        return roots;
    }

    public static DiagnosticsReport ValidateRemoteReport(DiagnosticsReport? report)
    {
        if (report == null)
        {
            throw new InvalidDataException("Diagnostics endpoint returned an empty payload.");
        }

        if (!IsValidStatus(report.OverallStatus))
        {
            throw new InvalidDataException("Diagnostics report is missing a valid overallStatus.");
        }

        if (report.GeneratedAtUtc == default)
        {
            throw new InvalidDataException("Diagnostics report is missing generatedAtUtc.");
        }

        if (string.IsNullOrWhiteSpace(report.Engine))
        {
            throw new InvalidDataException("Diagnostics report is missing engine metadata.");
        }

        if (report.Summary == null || report.Checks == null || report.Checks.Count == 0)
        {
            throw new InvalidDataException("Diagnostics report contains no checks.");
        }

        int passCount = 0;
        int warnCount = 0;
        int failCount = 0;
        int skippedCount = 0;

        foreach (var check in report.Checks)
        {
            if (check == null ||
                string.IsNullOrWhiteSpace(check.Id) ||
                string.IsNullOrWhiteSpace(check.Message) ||
                !IsValidStatus(check.Status))
            {
                throw new InvalidDataException("Diagnostics report contains a malformed check entry.");
            }

            if (string.Equals(check.Status, DiagnosticStatus.Pass, StringComparison.OrdinalIgnoreCase)) passCount++;
            else if (string.Equals(check.Status, DiagnosticStatus.Warn, StringComparison.OrdinalIgnoreCase)) warnCount++;
            else if (string.Equals(check.Status, DiagnosticStatus.Fail, StringComparison.OrdinalIgnoreCase)) failCount++;
            else if (string.Equals(check.Status, DiagnosticStatus.Skipped, StringComparison.OrdinalIgnoreCase)) skippedCount++;
        }

        if (report.Summary.TotalChecks != report.Checks.Count ||
            report.Summary.PassedCount != passCount ||
            report.Summary.WarnCount != warnCount ||
            report.Summary.FailCount != failCount ||
            report.Summary.SkippedCount != skippedCount)
        {
            throw new InvalidDataException("Diagnostics report summary counts do not match its checks list.");
        }

        // The same rule the appliance applies: fail if any check fails, otherwise warn if any warns, otherwise pass.
        string expectedOverall = failCount > 0
            ? DiagnosticStatus.Fail
            : warnCount > 0 ? DiagnosticStatus.Warn : DiagnosticStatus.Pass;
        if (!string.Equals(report.OverallStatus, expectedOverall, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Diagnostics report overallStatus contradicts its check results.");
        }

        return report;
    }

    private static bool IsValidStatus(string? status)
        => string.Equals(status, DiagnosticStatus.Pass, StringComparison.OrdinalIgnoreCase) ||
           string.Equals(status, DiagnosticStatus.Warn, StringComparison.OrdinalIgnoreCase) ||
           string.Equals(status, DiagnosticStatus.Fail, StringComparison.OrdinalIgnoreCase) ||
           string.Equals(status, DiagnosticStatus.Skipped, StringComparison.OrdinalIgnoreCase);

    public static async Task WriteHumanTableAsync(DiagnosticsReport report, TextWriter output)
    {
        string overallLabel = report.OverallStatus.ToUpperInvariant();
        await output.WriteLineAsync(
            $"TUM-OpenSIEM Appliance Diagnostics [{overallLabel}]  " +
            $"({report.Summary.PassedCount} pass, {report.Summary.WarnCount} warn, {report.Summary.FailCount} fail, {report.Summary.SkippedCount} skipped, " +
            $"{report.TotalDurationMs.ToString("F1", CultureInfo.InvariantCulture)} ms)").ConfigureAwait(false);
        await output.WriteLineAsync($"Generated: {report.GeneratedAtUtc:O}  Engine: {report.Engine} v{report.Version}").ConfigureAwait(false);
        await output.WriteLineAsync(new string('-', 96)).ConfigureAwait(false);
        await output.WriteLineAsync($"{"STATUS",-9} {"CHECK",-32} {"DURATION",9}  MESSAGE").ConfigureAwait(false);
        await output.WriteLineAsync(new string('-', 96)).ConfigureAwait(false);

        foreach (var check in report.Checks)
        {
            string badge = check.Status.ToUpperInvariant();
            string dur = $"{check.DurationMs.ToString("F0", CultureInfo.InvariantCulture)} ms";
            string idCol = check.Id.Length > 32 ? check.Id[..29] + "..." : check.Id;
            await output.WriteLineAsync($"{badge,-9} {idCol,-32} {dur,9}  {check.Message}").ConfigureAwait(false);
        }

        var actionable = report.Checks
            .Where(c => (c.Status == DiagnosticStatus.Fail || c.Status == DiagnosticStatus.Warn) && !string.IsNullOrWhiteSpace(c.Remediation))
            .ToList();

        if (actionable.Count > 0)
        {
            await output.WriteLineAsync(new string('-', 96)).ConfigureAwait(false);
            await output.WriteLineAsync("Remediation Hints:").ConfigureAwait(false);
            foreach (var item in actionable)
            {
                await output.WriteLineAsync($"  [{item.Status.ToUpperInvariant()}] {item.Id}: {item.Remediation}").ConfigureAwait(false);
            }
        }
    }
}

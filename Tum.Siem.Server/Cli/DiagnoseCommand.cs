// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Serialization;

namespace Tum.Siem.Server.Cli;

/// <summary>
/// One-command appliance self-diagnostics CLI:
/// <c>dotnet Tum.Siem.Server.dll --diagnose [--json] [--url &lt;base-url&gt;] [--insecure]</c>.
/// Runs local diagnostics directly (without starting the web host) or queries a running server's
/// <c>GET /api/diagnostics</c> endpoint when <c>--url</c> (or <c>TUM_SIEM_DIAGNOSE_URL</c>) is supplied.
/// Exit codes: 0 when all checks pass or warn only; 1 when any check fails or remote check fails; 2 on usage error.
/// </summary>
public static class DiagnoseCommand
{
    public const string FlagName = "--diagnose";
    public const string SubcommandName = "diagnose";
    public const string UrlEnvVar = "TUM_SIEM_DIAGNOSE_URL";
    public const string TokenEnvVar = "TUM_SIEM_TOKEN";

    private static readonly JsonSerializerOptions IndentedWebJson = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private const string Usage = """
        Usage:
          dotnet Tum.Siem.Server.dll --diagnose [--json] [--url <base-url>] [--insecure]

        Options:
          --json            Print machine-readable JSON report instead of the human summary table.
          --url <base-url>  Query a running appliance's GET /api/diagnostics endpoint (or set TUM_SIEM_DIAGNOSE_URL).
                            Supply an admin bearer token in the TUM_SIEM_TOKEN environment variable.
          --insecure        Allow untrusted/self-signed HTTPS certificates when using --url.
          -h, --help        Show this help message.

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
        CancellationToken cancellationToken = default)
    {
        bool asJson = false;
        bool insecure = false;
        string? remoteUrl = Environment.GetEnvironmentVariable(UrlEnvVar);

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--json":
                    asJson = true;
                    break;
                case "--insecure":
                    insecure = true;
                    break;
                case "--url" when i + 1 < args.Length:
                    remoteUrl = args[++i];
                    break;
                case "-h":
                case "--help":
                    await stdout.WriteLineAsync(Usage).ConfigureAwait(false);
                    return 0;
                default:
                    await stderr.WriteLineAsync($"Unknown or incomplete argument '{args[i]}'.{Environment.NewLine}{Usage}").ConfigureAwait(false);
                    return 2;
            }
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
                report = await FetchRemoteReportAsync(baseUri, insecure, remoteHttpClient, cancellationToken).ConfigureAwait(false);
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
                    : await RunLocalDiagnosticsAsync(cancellationToken).ConfigureAwait(false);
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

        return report.Summary.FailCount > 0 || string.Equals(report.OverallStatus, DiagnosticStatus.Fail, StringComparison.OrdinalIgnoreCase)
            ? 1
            : 0;
    }

    private static async Task<DiagnosticsReport> RunLocalDiagnosticsAsync(CancellationToken cancellationToken)
    {
        var builder = WebApplication.CreateBuilder(Array.Empty<string>());
        builder.Logging.ClearProviders();
        builder.Services.AddSiemInfrastructure(builder.Configuration);

        await using var app = builder.Build();
        var service = app.Services.GetRequiredService<IApplianceDiagnosticsService>();
        return await service.RunDiagnosticsAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<DiagnosticsReport> FetchRemoteReportAsync(
        Uri baseUri,
        bool insecure,
        HttpClient? injectedClient,
        CancellationToken cancellationToken)
    {
        bool ownsClient = injectedClient == null;
        HttpClient client;
        if (injectedClient != null)
        {
            client = injectedClient;
        }
        else
        {
            var handler = new HttpClientHandler();
            if (insecure)
            {
                handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            }

            client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        }

        try
        {
            string baseString = baseUri.ToString().TrimEnd('/');
            string endpoint = baseString.EndsWith("/api/diagnostics", StringComparison.OrdinalIgnoreCase)
                ? baseString
                : $"{baseString}/api/diagnostics";

            using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            string? token = Environment.GetEnvironmentVariable(TokenEnvVar);
            if (!string.IsNullOrWhiteSpace(token))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Trim());
            }

            using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidOperationException($"HTTP {(int)response.StatusCode} {response.ReasonPhrase}");
            }

            string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return ServerAotJson.Deserialize<DiagnosticsReport>(body, IndentedWebJson)
                ?? throw new InvalidDataException("Diagnostics endpoint returned an empty payload.");
        }
        finally
        {
            if (ownsClient)
            {
                client.Dispose();
            }
        }
    }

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

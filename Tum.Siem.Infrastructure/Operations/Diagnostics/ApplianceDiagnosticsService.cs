// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Globalization;
using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Operations.Snmp;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations.Diagnostics;

/// <summary>
/// Orchestrates appliance self-diagnostics across ClickHouse, NTP clock sync, TLS certificates &amp; CRLs,
/// WORM ledger durability &amp; cached chain integrity, PostgreSQL control plane, and configured listener ports.
/// </summary>
public sealed class ApplianceDiagnosticsService : IApplianceDiagnosticsService
{
    public const string ClickHouseHttpClientName = "DiagnosticsClickHouse";
    public const string CrlHttpClientName = "DiagnosticsCrl";

    private readonly ClickHouseDiagnosticsChecker _clickHouseChecker;
    private readonly ClockDiagnosticsChecker _clockChecker;
    private readonly TlsCertificateDiagnosticsChecker _tlsChecker;
    private readonly ITamperProofLogStorage _ledgerStorage;
    private readonly CachedLedgerIntegrityVerifier _integrityVerifier;
    private readonly TumLogOptions _tumLogOptions;
    private readonly SiemServerOptions _siemOptions;
    private readonly DiagnosticsOptions _diagnosticsOptions;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly SyslogListenerOptions? _syslogOptions;
    private readonly SyslogListenerService? _syslogListener;
    private readonly SnmpTrapListenerOptions? _snmpOptions;
    private readonly SnmpTrapListenerService? _snmpListener;
    private readonly IHttpListenerInfoProvider? _httpListenerInfo;
    private readonly ITenantContext? _tenantContext;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<ApplianceDiagnosticsService> _logger;

    public ApplianceDiagnosticsService(
        ITamperProofLogStorage ledgerStorage,
        CachedLedgerIntegrityVerifier integrityVerifier,
        TumLogOptions tumLogOptions,
        IOptions<SiemServerOptions> siemOptions,
        IOptions<ClickHouseStorageOptions> clickHouseOptions,
        IOptions<DiagnosticsOptions> diagnosticsOptions,
        IConfiguration configuration,
        IHttpClientFactory httpClientFactory,
        IControlPlaneStore? controlPlaneStore = null,
        IOptions<SyslogListenerOptions>? syslogOptions = null,
        SyslogListenerService? syslogListener = null,
        IOptions<SnmpTrapListenerOptions>? snmpOptions = null,
        SnmpTrapListenerService? snmpListener = null,
        IHttpListenerInfoProvider? httpListenerInfo = null,
        ITenantContext? tenantContext = null,
        TimeProvider? timeProvider = null,
        ILogger<ApplianceDiagnosticsService>? logger = null)
        : this(
            ledgerStorage,
            integrityVerifier,
            tumLogOptions,
            siemOptions?.Value ?? new SiemServerOptions(),
            clickHouseOptions?.Value ?? new ClickHouseStorageOptions(),
            diagnosticsOptions?.Value ?? new DiagnosticsOptions(),
            configuration.GetValue("Siem:NtpCheckEnabled", true),
            () => httpClientFactory.CreateClient(ClickHouseHttpClientName),
            () => httpClientFactory.CreateClient(CrlHttpClientName),
            controlPlaneStore,
            syslogOptions?.Value,
            syslogListener,
            snmpOptions?.Value,
            snmpListener,
            httpListenerInfo,
            tenantContext,
            timeProvider,
            logger)
    {
    }

    /// <summary>Direct constructor for unit testing with custom HTTP client factories and test doubles.</summary>
    public ApplianceDiagnosticsService(
        ITamperProofLogStorage ledgerStorage,
        CachedLedgerIntegrityVerifier integrityVerifier,
        TumLogOptions tumLogOptions,
        SiemServerOptions siemOptions,
        ClickHouseStorageOptions clickHouseOptions,
        DiagnosticsOptions diagnosticsOptions,
        bool ntpCheckEnabled,
        Func<HttpClient> clickHouseHttpClientFactory,
        Func<HttpClient>? crlHttpClientFactory = null,
        IControlPlaneStore? controlPlaneStore = null,
        SyslogListenerOptions? syslogOptions = null,
        SyslogListenerService? syslogListener = null,
        SnmpTrapListenerOptions? snmpOptions = null,
        SnmpTrapListenerService? snmpListener = null,
        IHttpListenerInfoProvider? httpListenerInfo = null,
        ITenantContext? tenantContext = null,
        TimeProvider? timeProvider = null,
        ILogger<ApplianceDiagnosticsService>? logger = null)
    {
        _ledgerStorage = ledgerStorage ?? throw new ArgumentNullException(nameof(ledgerStorage));
        _integrityVerifier = integrityVerifier ?? throw new ArgumentNullException(nameof(integrityVerifier));
        _tumLogOptions = tumLogOptions ?? throw new ArgumentNullException(nameof(tumLogOptions));
        _siemOptions = siemOptions ?? throw new ArgumentNullException(nameof(siemOptions));
        _diagnosticsOptions = diagnosticsOptions ?? throw new ArgumentNullException(nameof(diagnosticsOptions));
        _controlPlaneStore = controlPlaneStore;
        _syslogOptions = syslogOptions;
        _syslogListener = syslogListener;
        _snmpOptions = snmpOptions;
        _snmpListener = snmpListener;
        _httpListenerInfo = httpListenerInfo;
        _tenantContext = tenantContext;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<ApplianceDiagnosticsService>.Instance;

        _clickHouseChecker = new ClickHouseDiagnosticsChecker(
            clickHouseOptions ?? new ClickHouseStorageOptions(),
            _diagnosticsOptions,
            clickHouseHttpClientFactory ?? throw new ArgumentNullException(nameof(clickHouseHttpClientFactory)),
            tenantContext);

        _clockChecker = new ClockDiagnosticsChecker(
            _siemOptions,
            _diagnosticsOptions,
            ntpCheckEnabled,
            _timeProvider);

        _tlsChecker = new TlsCertificateDiagnosticsChecker(
            _diagnosticsOptions,
            _siemOptions,
            _syslogOptions,
            _httpListenerInfo,
            crlHttpClientFactory,
            _timeProvider);
    }

    public async Task<DiagnosticsReport> RunDiagnosticsAsync(CancellationToken cancellationToken = default)
    {
        var totalSw = Stopwatch.StartNew();

        Task<IReadOnlyList<DiagnosticCheckResult>> chTask = _clickHouseChecker.RunAsync(cancellationToken);
        Task<DiagnosticCheckResult> clockTask = _clockChecker.RunAsync(cancellationToken);
        Task<IReadOnlyList<DiagnosticCheckResult>> tlsTask = _tlsChecker.RunAsync(cancellationToken);
        Task<DiagnosticCheckResult> wormTask = CheckWormLedgerAsync(cancellationToken);
        Task<DiagnosticCheckResult> pgTask = CheckPostgresAsync(cancellationToken);
        DiagnosticCheckResult listenersResult = CheckListenerPorts();

        await Task.WhenAll(chTask, clockTask, tlsTask, wormTask, pgTask).ConfigureAwait(false);

        var checks = new List<DiagnosticCheckResult>();
        checks.AddRange(await chTask.ConfigureAwait(false));
        checks.Add(await clockTask.ConfigureAwait(false));
        checks.AddRange(await tlsTask.ConfigureAwait(false));
        checks.Add(await wormTask.ConfigureAwait(false));
        checks.Add(await pgTask.ConfigureAwait(false));
        checks.Add(listenersResult);

        totalSw.Stop();

        int passed = checks.Count(c => c.Status == DiagnosticStatus.Pass);
        int warned = checks.Count(c => c.Status == DiagnosticStatus.Warn);
        int failed = checks.Count(c => c.Status == DiagnosticStatus.Fail);
        int skipped = checks.Count(c => c.Status == DiagnosticStatus.Skipped);

        string overall = failed > 0
            ? DiagnosticStatus.Fail
            : warned > 0
                ? DiagnosticStatus.Warn
                : DiagnosticStatus.Pass;

        return new DiagnosticsReport
        {
            OverallStatus = overall,
            GeneratedAtUtc = _timeProvider.GetUtcNow(),
            TotalDurationMs = Math.Round(totalSw.Elapsed.TotalMilliseconds, 1),
            Engine = "TUM-OpenSIEM Sovereign Edition",
            Version = typeof(ApplianceDiagnosticsService).Assembly.GetName().Version?.ToString(3) ?? "2.0.0",
            Summary = new DiagnosticsSummary
            {
                TotalChecks = checks.Count,
                PassedCount = passed,
                WarnCount = warned,
                FailCount = failed,
                SkippedCount = skipped
            },
            Checks = checks
        };
    }

    private async Task<DiagnosticCheckResult> CheckWormLedgerAsync(CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        string baseDir = ResolveLedgerDirectory();
        string tenantId = _tenantContext?.TenantId ?? TenantIds.Default;
        string targetDir = tenantId == TenantIds.Default
            ? baseDir
            : TenantRoutedLedger.TenantDirectory(baseDir, tenantId);

        var details = new Dictionary<string, string>
        {
            ["directoryExists"] = "false",
            ["writable"] = "false",
            ["chainStatus"] = "unchecked"
        };

        if (!Directory.Exists(targetDir))
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = "WORM ledger directory does not exist.",
                Remediation = "Verify Siem:StorageDirectory is mounted and initialized before starting ingestion.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        details["directoryExists"] = "true";

        // Verify process write permission without altering any tumlog_*.jsonl ledger files.
        string probePath = Path.Combine(targetDir, $".diag-write-probe-{Guid.NewGuid():N}.tmp");
        try
        {
            await File.WriteAllBytesAsync(probePath, [(byte)'1'], cancellationToken).ConfigureAwait(false);
            details["writable"] = "true";
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = $"WORM ledger directory is not writable by the current process ({ex.GetType().Name}).",
                Remediation = "Grant read/write ownership on the WORM storage volume to the SIEM service account.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }
        finally
        {
            try
            {
                if (File.Exists(probePath))
                {
                    File.Delete(probePath);
                }
            }
            catch
            {
                // Best-effort cleanup of temp write probe.
            }
        }

        TimeSpan boundedWait = TimeSpan.FromMilliseconds(Math.Clamp(_diagnosticsOptions.LedgerVerifyWaitMs, 100, 30_000));
        LedgerIntegrityVerdict verdict;
        try
        {
            verdict = await _integrityVerifier
                .GetChainIntegrityStatusAsync(_ledgerStorage, boundedWait, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "WORM ledger integrity diagnostic check threw an exception.");
            verdict = LedgerIntegrityVerdict.VerificationUnavailable;
        }

        sw.Stop();
        details["chainStatus"] = verdict.ToString();

        return verdict switch
        {
            LedgerIntegrityVerdict.VerifiedIntact => new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Pass,
                Message = "WORM ledger directory is writable and SHA-256 Merkle chain integrity is verified.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            },
            LedgerIntegrityVerdict.TamperDetected => new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = "WORM ledger integrity verifier detected a broken or tampered hash chain.",
                Remediation = "Investigate ledger files immediately and verify Siem:Ledger:HmacKey matches the key used to seal entries.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            },
            _ => new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = $"WORM ledger integrity verification did not complete within {boundedWait.TotalMilliseconds:F0} ms (fail-closed).",
                Remediation = "Retry diagnostics once the background ledger scan finishes or inspect storage I/O health.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            }
        };
    }

    private async Task<DiagnosticCheckResult> CheckPostgresAsync(CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();

        if (_controlPlaneStore == null)
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "control_plane.postgres",
                Name = "PostgreSQL Control Plane",
                Category = "control_plane",
                Status = DiagnosticStatus.Skipped,
                Message = $"PostgreSQL control plane is not configured (using {ControlPlanePersistenceOptions.LocalJsonBackendName}).",
                Remediation = "Set ConnectionStrings:AppDatabase to enable durable PostgreSQL control-plane persistence.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = new Dictionary<string, string>
                {
                    ["backend"] = ControlPlanePersistenceOptions.LocalJsonBackendName
                }
            };
        }

        TimeSpan timeout = TimeSpan.FromSeconds(Math.Clamp(_diagnosticsOptions.ProbeTimeoutSeconds, 1, 30));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);

        try
        {
            bool healthy = await _controlPlaneStore.CheckHealthAsync(cts.Token).ConfigureAwait(false);
            sw.Stop();

            return new DiagnosticCheckResult
            {
                Id = "control_plane.postgres",
                Name = "PostgreSQL Control Plane",
                Category = "control_plane",
                Status = healthy ? DiagnosticStatus.Pass : DiagnosticStatus.Fail,
                Message = healthy
                    ? $"Control plane ({_controlPlaneStore.BackendName}) is reachable and healthy."
                    : $"Control plane ({_controlPlaneStore.BackendName}) health probe failed.",
                Remediation = healthy
                    ? null
                    : "Verify PostgreSQL connectivity, credentials, and schema health for ConnectionStrings:AppDatabase.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = new Dictionary<string, string>
                {
                    ["backend"] = _controlPlaneStore.BackendName
                }
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            string reason = ex is OperationCanceledException ? $"timed out after {timeout.TotalSeconds:F0}s" : ex.GetType().Name;
            return new DiagnosticCheckResult
            {
                Id = "control_plane.postgres",
                Name = "PostgreSQL Control Plane",
                Category = "control_plane",
                Status = DiagnosticStatus.Fail,
                Message = $"Control plane ({_controlPlaneStore.BackendName}) health probe failed ({reason}).",
                Remediation = "Verify PostgreSQL service status and network connectivity.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = new Dictionary<string, string>
                {
                    ["backend"] = _controlPlaneStore.BackendName
                }
            };
        }
    }

    private DiagnosticCheckResult CheckListenerPorts()
    {
        var sw = Stopwatch.StartNew();
        var bound = new List<string>();
        var unbound = new List<string>();
        var details = new Dictionary<string, string>();

        // Syslog UDP (e.g. 514 / 5514)
        if (_syslogOptions?.UdpPort is { } udpPort)
        {
            if (_syslogListener?.UdpEndpoint is { } ep)
            {
                string label = $"syslog-udp:{ep.Port}";
                bound.Add(label);
                details["syslogUdp"] = $"bound ({ep.Port})";
            }
            else
            {
                unbound.Add($"syslog-udp:{udpPort}");
                details["syslogUdp"] = $"not_bound ({udpPort})";
            }
        }
        else
        {
            details["syslogUdp"] = "disabled";
        }

        // Syslog TCP (e.g. 514 / 5514)
        if (_syslogOptions?.TcpPort is { } tcpPort)
        {
            if (_syslogListener?.TcpEndpoint is { } ep)
            {
                string label = $"syslog-tcp:{ep.Port}";
                bound.Add(label);
                details["syslogTcp"] = $"bound ({ep.Port})";
            }
            else
            {
                unbound.Add($"syslog-tcp:{tcpPort}");
                details["syslogTcp"] = $"not_bound ({tcpPort})";
            }
        }
        else
        {
            details["syslogTcp"] = "disabled";
        }

        // Syslog TLS (e.g. 6514)
        if (_syslogOptions?.TlsPort is { } tlsPort)
        {
            if (_syslogListener?.TlsEndpoint is { } ep)
            {
                string label = $"syslog-tls:{ep.Port}";
                bound.Add(label);
                details["syslogTls"] = $"bound ({ep.Port})";
            }
            else
            {
                unbound.Add($"syslog-tls:{tlsPort}");
                details["syslogTls"] = $"not_bound ({tlsPort})";
            }
        }
        else
        {
            details["syslogTls"] = "disabled";
        }

        // SNMP Trap UDP (if configured)
        if (_snmpOptions?.UdpPort is { } snmpPort)
        {
            if (_snmpListener?.UdpEndpoint is { } ep)
            {
                bound.Add($"snmp-udp:{ep.Port}");
                details["snmpUdp"] = $"bound ({ep.Port})";
            }
            else
            {
                unbound.Add($"snmp-udp:{snmpPort}");
                details["snmpUdp"] = $"not_bound ({snmpPort})";
            }
        }

        // HTTP/HTTPS + OTLP (/v1/logs)
        var httpBound = _httpListenerInfo?.GetBoundHttpAddresses() ?? Array.Empty<string>();
        var httpConfigured = _httpListenerInfo?.GetConfiguredHttpUrls() ?? Array.Empty<string>();
        if (httpBound.Count > 0)
        {
            foreach (string addr in httpBound)
            {
                string sanitized = SanitizeListenerAddress(addr);
                bound.Add($"http:{sanitized}");
            }

            details["httpListeners"] = string.Join(", ", httpBound.Select(SanitizeListenerAddress));
            if (_diagnosticsOptions.OtlpEnabled)
            {
                if (_diagnosticsOptions.OtlpPort is { } dedicatedOtlpPort)
                {
                    bool otlpPortFound = httpBound.Any(a => TryGetPort(a) == dedicatedOtlpPort);
                    if (otlpPortFound)
                    {
                        bound.Add($"otlp-http:{dedicatedOtlpPort}");
                        details["otlp"] = $"bound ({dedicatedOtlpPort}/v1/logs)";
                    }
                    else
                    {
                        unbound.Add($"otlp-http:{dedicatedOtlpPort}");
                        details["otlp"] = $"not_bound ({dedicatedOtlpPort})";
                    }
                }
                else
                {
                    details["otlp"] = "enabled (/v1/logs on HTTP/HTTPS listener)";
                }
            }
            else
            {
                details["otlp"] = "disabled";
            }
        }
        else if (httpConfigured.Count > 0)
        {
            // Offline CLI mode (host not actively serving HTTP): report configured URLs honestly.
            details["httpListeners"] = "offline_check (" + string.Join(", ", httpConfigured.Select(SanitizeListenerAddress)) + ")";
            details["otlp"] = _diagnosticsOptions.OtlpEnabled ? "configured (/v1/logs)" : "disabled";
        }
        else
        {
            details["httpListeners"] = "none_reported";
            details["otlp"] = _diagnosticsOptions.OtlpEnabled ? "configured (/v1/logs)" : "disabled";
        }

        sw.Stop();

        if (unbound.Count > 0)
        {
            return new DiagnosticCheckResult
            {
                Id = "listeners.ports",
                Name = "Ingestion & API Listener Ports",
                Category = "listeners",
                Status = DiagnosticStatus.Fail,
                Message = $"Configured listener port(s) are not bound: {string.Join(", ", unbound)}.",
                Remediation = "Check for port conflicts, container port bindings, or missing CAP_NET_BIND_SERVICE for privileged ports (< 1024).",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        string boundSummary = bound.Count > 0
            ? $"Bound listeners: {string.Join(", ", bound)}."
            : "No dedicated syslog/SNMP listener ports are enabled.";

        return new DiagnosticCheckResult
        {
            Id = "listeners.ports",
            Name = "Ingestion & API Listener Ports",
            Category = "listeners",
            Status = DiagnosticStatus.Pass,
            Message = boundSummary,
            DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
            Details = details
        };
    }

    private string ResolveLedgerDirectory()
    {
        string raw = !string.IsNullOrWhiteSpace(_tumLogOptions.StorageDirectory)
            ? _tumLogOptions.StorageDirectory.Trim()
            : (!string.IsNullOrWhiteSpace(_siemOptions.StorageDirectory) ? _siemOptions.StorageDirectory.Trim() : "tum_logs");

        return Path.IsPathRooted(raw) ? raw : Path.Combine(AppContext.BaseDirectory, raw);
    }

    private static string SanitizeListenerAddress(string address)
    {
        if (Uri.TryCreate(address, UriKind.Absolute, out var uri))
        {
            return $"{uri.Scheme}://{uri.Host}:{uri.Port}";
        }

        return address;
    }

    private static int? TryGetPort(string address)
        => Uri.TryCreate(address, UriKind.Absolute, out var uri) ? uri.Port : null;
}

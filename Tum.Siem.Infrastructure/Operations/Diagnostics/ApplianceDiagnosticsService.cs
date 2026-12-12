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
    private readonly Func<ITamperProofLogStorage> _ledgerStorageFactory;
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
        Func<ITamperProofLogStorage> ledgerStorageFactory,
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
            ledgerStorageFactory,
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
            ledgerStorage != null ? () => ledgerStorage : throw new ArgumentNullException(nameof(ledgerStorage)),
            integrityVerifier,
            tumLogOptions,
            siemOptions,
            clickHouseOptions,
            diagnosticsOptions,
            configuration,
            httpClientFactory,
            controlPlaneStore,
            syslogOptions,
            syslogListener,
            snmpOptions,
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
        : this(
            ledgerStorage != null ? () => ledgerStorage : throw new ArgumentNullException(nameof(ledgerStorage)),
            integrityVerifier,
            tumLogOptions,
            siemOptions,
            clickHouseOptions,
            diagnosticsOptions,
            ntpCheckEnabled,
            clickHouseHttpClientFactory,
            crlHttpClientFactory,
            controlPlaneStore,
            syslogOptions,
            syslogListener,
            snmpOptions,
            snmpListener,
            httpListenerInfo,
            tenantContext,
            timeProvider,
            logger)
    {
    }

    /// <summary>Direct constructor with deferred ledger storage resolution so offline CLI diagnostics never initialize storage directories.</summary>
    public ApplianceDiagnosticsService(
        Func<ITamperProofLogStorage> ledgerStorageFactory,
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
        _ledgerStorageFactory = ledgerStorageFactory ?? throw new ArgumentNullException(nameof(ledgerStorageFactory));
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

    public Task<DiagnosticsReport> RunDiagnosticsAsync(CancellationToken cancellationToken = default)
        => RunDiagnosticsAsync(DiagnosticsExecutionMode.LiveHost, cancellationToken);

    public async Task<DiagnosticsReport> RunDiagnosticsAsync(
        DiagnosticsExecutionMode mode,
        CancellationToken cancellationToken = default)
    {
        bool offlineMode = mode == DiagnosticsExecutionMode.OfflineCli;
        var totalSw = Stopwatch.StartNew();

        Task<IReadOnlyList<DiagnosticCheckResult>> chTask = _clickHouseChecker.RunAsync(cancellationToken);
        Task<DiagnosticCheckResult> clockTask = _clockChecker.RunAsync(cancellationToken);
        Task<IReadOnlyList<DiagnosticCheckResult>> tlsTask = _tlsChecker.RunAsync(cancellationToken);
        Task<DiagnosticCheckResult> wormTask = CheckWormLedgerAsync(offlineMode, cancellationToken);
        Task<DiagnosticCheckResult> pgTask = CheckPostgresAsync(cancellationToken);
        DiagnosticCheckResult listenersResult = CheckListenerPorts(offlineMode);

        await Task.WhenAll(chTask, clockTask, tlsTask, wormTask, pgTask).ConfigureAwait(false);

        var checks = new List<DiagnosticCheckResult>();
        checks.AddRange(await chTask.ConfigureAwait(false));
        checks.Add(await clockTask.ConfigureAwait(false));
        checks.AddRange(await tlsTask.ConfigureAwait(false));
        checks.Add(await wormTask.ConfigureAwait(false));
        checks.Add(await pgTask.ConfigureAwait(false));
        checks.Add(listenersResult);
        if (DiagnosticsConfigurationError != null)
        {
            checks.Add(new DiagnosticCheckResult
            {
                Id = "diagnostics.config",
                Name = "Diagnostics Configuration",
                Category = "diagnostics",
                Status = DiagnosticStatus.Fail,
                Message = $"Diagnostics configuration invalid: {DiagnosticsConfigurationError}. The other checks ran with default thresholds and timeouts.",
                Remediation = $"Correct the values under {DiagnosticsOptions.SectionName} (numbers for thresholds, timeouts and ports).",
                DurationMs = 0
            });
        }

        if (WormArchiveConfigurationError != null)
        {
            checks.Add(new DiagnosticCheckResult
            {
                Id = "worm.archive.config",
                Name = "WORM Archive Configuration",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = $"WORM archive configuration invalid: {WormArchiveConfigurationError}. The serving host refuses to start with it, and the archive worker is not started.",
                Remediation = "Correct the values under Siem:WormArchive (ArchiveAfterDays 0-36500, CheckIntervalMinutes 1-1440).",
                DurationMs = 0
            });
        }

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

    private async Task<DiagnosticCheckResult> CheckWormLedgerAsync(bool offlineMode, CancellationToken cancellationToken)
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

        if (offlineMode)
        {
            return await VerifyOfflineLedgerSnapshotAsync(targetDir, boundedWait, details, sw, cancellationToken).ConfigureAwait(false);
        }

        LedgerIntegrityVerdict verdict;
        try
        {
            ITamperProofLogStorage storage = _ledgerStorageFactory();
            verdict = await _integrityVerifier
                .GetChainIntegrityStatusAsync(storage, boundedWait, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "WORM ledger integrity diagnostic check threw an exception.");
            verdict = LedgerIntegrityVerdict.VerificationUnavailable;
        }

        sw.Stop();
        details["chainStatus"] = verdict.ToString();
        details["verificationMode"] = "live_host";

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

    /// <summary>Resolves the control-plane store lazily when none was passed to the constructor.</summary>
    internal Func<IControlPlaneStore?>? ControlPlaneStoreFactory { get; init; }

    /// <summary>Why the ClickHouse settings could not be bound (offline CLI only); reported as a failed connectivity check.</summary>
    internal string? ClickHouseConfigurationError
    {
        get => _clickHouseChecker.ConfigurationError;
        init => _clickHouseChecker.ConfigurationError = value;
    }

    /// <summary>Why the Syslog or SNMP listener settings could not be bound (offline CLI only); reported as a failed port check.</summary>
    internal string? ListenerConfigurationError { get; init; }

    /// <summary>A listener setting the binder dropped without preventing startup (for example one invalid SNMPv3 user).</summary>
    internal string? ListenerConfigurationOmission { get; init; }

    /// <summary>
    /// The Syslog settings could not be bound, so no Syslog options were passed: the Syslog TLS check reports itself as
    /// unverified instead of reading their absence as a disabled listener.
    /// </summary>
    internal bool SyslogConfigurationUnreadable
    {
        get => _tlsChecker.SyslogConfigurationUnreadable;
        init => _tlsChecker.SyslogConfigurationUnreadable = value;
    }

    /// <summary>Why <c>Siem:Diagnostics</c> could not be bound; the checks run with default thresholds and this is reported as a failed check.</summary>
    internal string? DiagnosticsConfigurationError { get; init; }

    /// <summary>Why <c>Siem:WormArchive</c> failed validation (offline CLI only); reported as a failed check instead of aborting the report.</summary>
    internal string? WormArchiveConfigurationError { get; init; }

    /// <summary>Offline ledger scan. Replaceable so tests can stall it.</summary>
    internal Func<string, byte[]?, CancellationToken, Task<TamperProofLogChain.OfflineLedgerSnapshotResult>> OfflineSnapshotVerifier { get; init; }
        = TamperProofLogChain.VerifyDirectorySnapshotAsync;

    private async Task<DiagnosticCheckResult> VerifyOfflineLedgerSnapshotAsync(
        string targetDir,
        TimeSpan boundedWait,
        Dictionary<string, string> details,
        Stopwatch sw,
        CancellationToken cancellationToken)
    {
        details["verificationMode"] = "offline_snapshot";
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(boundedWait);

        TamperProofLogChain.OfflineLedgerSnapshotResult snapshot;
        try
        {
            // Off the caller's thread with its own wait: directory enumeration and stat calls never observe the token.
            snapshot = await Task
                .Run(() => OfflineSnapshotVerifier(targetDir, _tumLogOptions.LedgerHmacKey, timeoutCts.Token), CancellationToken.None)
                .WaitAsync(boundedWait, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            details["chainStatus"] = LedgerIntegrityVerdict.VerificationUnavailable.ToString();
            return new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = $"Offline WORM ledger snapshot verification did not complete within {boundedWait.TotalMilliseconds:F0} ms (fail-closed).",
                Remediation = "Query the running appliance with --diagnose --url <https-url> or increase Siem:Diagnostics:LedgerVerifyWaitMs.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Offline WORM ledger snapshot verification threw an exception.");
            sw.Stop();
            details["chainStatus"] = LedgerIntegrityVerdict.VerificationUnavailable.ToString();
            return new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = $"Offline WORM ledger verification failed ({ex.GetType().Name}).",
                Remediation = "Verify WORM ledger file permissions and Siem:Ledger:HmacKey configuration.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        sw.Stop();
        details["chainStatus"] = snapshot.Status.ToString();
        details["entriesVerified"] = snapshot.EntriesVerified.ToString(CultureInfo.InvariantCulture);
        if (snapshot.Status == TamperProofLogChain.OfflineLedgerSnapshotStatus.DirectoryMissing)
        {
            // The directory vanished after the earlier existence and write probes; do not keep reporting those as current.
            details["directoryExists"] = "false";
            details["writable"] = "false";
        }

        return snapshot.Status switch
        {
            TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedIntact => new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Pass,
                Message = $"WORM ledger directory is writable and offline snapshot verified intact ({snapshot.EntriesVerified} entries).",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            },
            TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedSnapshotWithLiveWriter => new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Warn,
                Message = $"Offline snapshot verified {snapshot.EntriesVerified} ledger entries, but a live writer appended during the scan.",
                Remediation = "Run --diagnose --url <https-url> against the running appliance (or stop the server) for an authoritative integrity check.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            },
            TamperProofLogChain.OfflineLedgerSnapshotStatus.SnapshotUnstable => new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = "Offline snapshot was inconclusive: the newest ledger file shrank during the scan (fail-closed).",
                Remediation = "Rerun diagnostics; if it persists, query the running appliance with --diagnose --url <https-url> or investigate the ledger files.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            },
            TamperProofLogChain.OfflineLedgerSnapshotStatus.DirectoryMissing => new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = "WORM ledger directory does not exist.",
                Remediation = "Verify Siem:StorageDirectory is mounted and initialized before starting ingestion.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            },
            _ => new DiagnosticCheckResult
            {
                Id = "worm.ledger",
                Name = "WORM Ledger Storage & Integrity",
                Category = "worm",
                Status = DiagnosticStatus.Fail,
                Message = "WORM ledger integrity verifier detected a broken or tampered hash chain.",
                Remediation = "Investigate ledger files immediately and verify Siem:Ledger:HmacKey matches the key used to seal entries.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            }
        };
    }

    private async Task<DiagnosticCheckResult> CheckPostgresAsync(CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();

        IControlPlaneStore? store;
        try
        {
            store = _controlPlaneStore ?? ControlPlaneStoreFactory?.Invoke();
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "PostgreSQL control-plane store could not be constructed.");
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "control_plane.postgres",
                Name = "PostgreSQL Control Plane",
                Category = "control_plane",
                Status = DiagnosticStatus.Fail,
                Message = $"PostgreSQL control plane could not be initialized ({ex.GetType().Name}).",
                Remediation = "Fix ConnectionStrings:AppDatabase (host, numeric port, database and credentials).",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }

        if (store == null)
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
            bool healthy = await store.CheckHealthAsync(cts.Token).ConfigureAwait(false);
            sw.Stop();

            return new DiagnosticCheckResult
            {
                Id = "control_plane.postgres",
                Name = "PostgreSQL Control Plane",
                Category = "control_plane",
                Status = healthy ? DiagnosticStatus.Pass : DiagnosticStatus.Fail,
                Message = healthy
                    ? $"Control plane ({store.BackendName}) is reachable and healthy."
                    : $"Control plane ({store.BackendName}) health probe failed.",
                Remediation = healthy
                    ? null
                    : "Verify PostgreSQL connectivity, credentials, and schema health for ConnectionStrings:AppDatabase.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = new Dictionary<string, string>
                {
                    ["backend"] = store.BackendName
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
                Message = $"Control plane ({store.BackendName}) health probe failed ({reason}).",
                Remediation = "Verify PostgreSQL service status and network connectivity.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = new Dictionary<string, string>
                {
                    ["backend"] = store.BackendName
                }
            };
        }
    }

    // The server maps POST /v1/logs regardless of Siem:Diagnostics:OtlpEnabled, which only turns this check off: never
    // report the endpoint as disabled while it still accepts authorized ingestion.
    private const string OtlpCheckDisabled = "unverified (check disabled; POST /v1/logs is still served)";

    private DiagnosticCheckResult CheckListenerPorts(bool offlineMode)
    {
        var sw = Stopwatch.StartNew();
        var bound = new List<string>();
        var unbound = new List<string>();
        var unverified = new List<string>();
        var details = new Dictionary<string, string>();
        if (offlineMode)
        {
            details["mode"] = "offline_cli";
        }

        if (ListenerConfigurationError != null)
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "listeners.ports",
                Name = "Ingestion & API Listener Ports",
                Category = "listeners",
                Status = DiagnosticStatus.Fail,
                Message = $"Listener configuration invalid: {ListenerConfigurationError}. The server would refuse to start with these settings.",
                Remediation = "Correct the listener settings (ports must be numbers) under Siem:Syslog and Siem:SnmpTrap.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        if (ListenerConfigurationOmission != null)
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "listeners.ports",
                Name = "Ingestion & API Listener Ports",
                Category = "listeners",
                Status = DiagnosticStatus.Fail,
                Message = $"Listener configuration partly invalid: {ListenerConfigurationOmission}.",
                Remediation = "Correct the invalid SNMPv3 user entry under Siem:SnmpTrap:V3Users (check AuthProtocol and PrivProtocol), then restart.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        // A port the OS cannot bind is a configuration error, not an "offline, unverifiable" listener. 0 stays valid (ephemeral).
        var outOfRange = new List<string>();
        void CheckPortRange(string name, int? port)
        {
            if (port is < 0 or > 65535)
            {
                outOfRange.Add($"{name}={port}");
            }
        }

        CheckPortRange("Siem:Syslog:UdpPort", _syslogOptions?.UdpPort);
        CheckPortRange("Siem:Syslog:TcpPort", _syslogOptions?.TcpPort);
        CheckPortRange("Siem:Syslog:TlsPort", _syslogOptions?.TlsPort);
        CheckPortRange("Siem:SnmpTrap:UdpPort", _snmpOptions?.UdpPort);
        // The dedicated OTLP port is only read when the check is enabled; a disabled check ignores it.
        CheckPortRange("Siem:Diagnostics:OtlpPort", _diagnosticsOptions.OtlpEnabled ? _diagnosticsOptions.OtlpPort : null);
        if (outOfRange.Count > 0)
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "listeners.ports",
                Name = "Ingestion & API Listener Ports",
                Category = "listeners",
                Status = DiagnosticStatus.Fail,
                Message = $"Listener port out of range (0-65535): {string.Join(", ", outOfRange)}. The server cannot bind it.",
                Remediation = "Set the listed ports to a number between 0 and 65535.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        // Syslog UDP (e.g. 514 / 5514)
        if (_syslogOptions?.UdpPort is { } udpPort)
        {
            if (_syslogListener?.UdpEndpoint is { } ep)
            {
                string label = $"syslog-udp:{ep.Port}";
                bound.Add(label);
                details["syslogUdp"] = $"bound ({ep.Port})";
            }
            else if (offlineMode)
            {
                unverified.Add($"syslog-udp:{udpPort}");
                details["syslogUdp"] = $"unverified_offline ({udpPort})";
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
            else if (offlineMode)
            {
                unverified.Add($"syslog-tcp:{tcpPort}");
                details["syslogTcp"] = $"unverified_offline ({tcpPort})";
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
            else if (offlineMode)
            {
                unverified.Add($"syslog-tls:{tlsPort}");
                details["syslogTls"] = $"unverified_offline ({tlsPort})";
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
            else if (offlineMode)
            {
                unverified.Add($"snmp-udp:{snmpPort}");
                details["snmpUdp"] = $"unverified_offline ({snmpPort})";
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
                details["otlp"] = OtlpCheckDisabled;
            }
        }
        else if (httpConfigured.Count > 0)
        {
            // Offline CLI mode (host not actively serving HTTP): report configured URLs honestly.
            string configuredSummary = string.Join(", ", httpConfigured.Select(SanitizeListenerAddress));
            details["httpListeners"] = "offline_check (" + configuredSummary + ")";
            if (offlineMode)
            {
                foreach (string addr in httpConfigured)
                {
                    unverified.Add($"http:{SanitizeListenerAddress(addr)}");
                }
            }

            if (_diagnosticsOptions.OtlpEnabled && _diagnosticsOptions.OtlpPort is { } dedicatedOtlpPort)
            {
                if (offlineMode)
                {
                    unverified.Add($"otlp-http:{dedicatedOtlpPort}");
                    details["otlp"] = $"unverified_offline ({dedicatedOtlpPort}/v1/logs)";
                }
                else
                {
                    unbound.Add($"otlp-http:{dedicatedOtlpPort}");
                    details["otlp"] = $"not_bound ({dedicatedOtlpPort})";
                }
            }
            else
            {
                details["otlp"] = _diagnosticsOptions.OtlpEnabled ? "configured (/v1/logs)" : OtlpCheckDisabled;
            }
        }
        else
        {
            details["httpListeners"] = "none_reported";
            if (_diagnosticsOptions.OtlpEnabled && _diagnosticsOptions.OtlpPort is { } dedicatedOtlpPort)
            {
                if (offlineMode)
                {
                    unverified.Add($"otlp-http:{dedicatedOtlpPort}");
                    details["otlp"] = $"unverified_offline ({dedicatedOtlpPort}/v1/logs)";
                }
                else
                {
                    unbound.Add($"otlp-http:{dedicatedOtlpPort}");
                    details["otlp"] = $"not_bound ({dedicatedOtlpPort})";
                }
            }
            else
            {
                details["otlp"] = _diagnosticsOptions.OtlpEnabled ? "configured (/v1/logs)" : OtlpCheckDisabled;
            }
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

        if (offlineMode && unverified.Count > 0)
        {
            return new DiagnosticCheckResult
            {
                Id = "listeners.ports",
                Name = "Ingestion & API Listener Ports",
                Category = "listeners",
                Status = DiagnosticStatus.Warn,
                Message = $"Offline CLI mode: configured listener port(s) are unverified because the host was not started ({string.Join(", ", unverified)}).",
                Remediation = "Run --diagnose --url <https-url> against the running appliance to verify live socket bindings.",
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
        // Unchanged, as the WORM writer uses it: on Linux a trailing space is part of the directory name.
        string raw = !string.IsNullOrWhiteSpace(_tumLogOptions.StorageDirectory)
            ? _tumLogOptions.StorageDirectory
            : (!string.IsNullOrWhiteSpace(_siemOptions.StorageDirectory) ? _siemOptions.StorageDirectory : "tum_logs");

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

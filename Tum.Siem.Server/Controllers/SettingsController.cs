// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Tum.Siem.Server.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Runtime SIEM system settings inspection and administrator update endpoints
/// with Thai CCA Sec 26 retention invariants and atomic JSON persistence.
/// </summary>
[Authorize]
[ApiController]
[Route("api/settings")]
[Produces("application/json")]
public sealed class SettingsController : ControllerBase
{
    private const string SettingsFileName = "system_settings.json";
    private const string SystemSettingsKey = "system";
    private const int MinWormRetentionDays = 1;
    private const int AbsoluteMaxWormRetentionDays = 36500;
    private const double MinAlertRiskThreshold = 10.0;
    private const double MaxAlertRiskThreshold = 100.0;

    private static readonly object SettingsLock = new();

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    internal sealed record PersistedSystemSettings
    {
        public string? ApplicationName { get; init; }
        public string? Environment { get; init; }
        public double? AlertRiskThreshold { get; init; }
        public bool? EnableAutoPiiMasking { get; init; }
        public bool? EnableThreatDetection { get; init; }
        public bool? EnableMerkleChaining { get; init; }
        public int? WormRetentionDays { get; init; }
        public string? RetentionPolicyName { get; init; }
        public int? AdvisoryMinRetentionDays { get; init; }
        public int? MaxWormRetentionDays { get; init; }
        public bool? EnforcePolicyFloor { get; init; }
        public string? NtpServerHost { get; init; }
        public string? DefenseMode { get; init; }
        public string? DisplayCalendar { get; init; }
        public string? DisplayTimeZone { get; init; }
        public string[]? CorsOrigins { get; init; }
        public DateTimeOffset? UpdatedAtUtc { get; init; }
        public int? PendingShorteningPreviousRetention { get; set; }
        public int? PendingShorteningTargetRetention { get; set; }
        public string? PendingShorteningPolicyName { get; set; }
    }

    private readonly TumLogOptions _tumLogOptions;
    private readonly SiemServerOptions _siemOptions;
    private readonly ILogger<SettingsController> _logger;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly ITamperProofLogStorage? _ledgerStorage;
    private readonly ClickHouseStorageOptions? _clickHouseOptions;
    private readonly ITimeSyncStatus? _timeSync;
    private readonly IClickHouseRetentionSyncPort? _clickHouseRetentionSync;
    private readonly IStorageDiskProbe? _diskProbe;
    private readonly string _settingsFilePath;

    public SettingsController(
        TumLogOptions tumLogOptions,
        IOptions<SiemServerOptions> siemOptions,
        ILogger<SettingsController>? logger = null,
        IControlPlaneStore? controlPlaneStore = null,
        ITamperProofLogStorage? ledgerStorage = null,
        IOptions<ClickHouseStorageOptions>? clickHouseOptions = null,
        ITimeSyncStatus? timeSync = null,
        IClickHouseRetentionSyncPort? clickHouseRetentionSync = null,
        IStorageDiskProbe? diskProbe = null)
    {
        _tumLogOptions = tumLogOptions ?? throw new ArgumentNullException(nameof(tumLogOptions));
        _siemOptions = siemOptions?.Value ?? throw new ArgumentNullException(nameof(siemOptions));
        _logger = logger ?? NullLogger<SettingsController>.Instance;
        _controlPlaneStore = controlPlaneStore;
        _ledgerStorage = ledgerStorage;
        _clickHouseOptions = clickHouseOptions?.Value;
        _timeSync = timeSync;
        _clickHouseRetentionSync = clickHouseRetentionSync;
        _diskProbe = diskProbe;
        _settingsFilePath = ResolveSettingsFilePath(_tumLogOptions.StorageDirectory, _siemOptions.StorageDirectory);
    }

    /// <summary>
    /// Retrieves current runtime SIEM system configuration.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsRead)]
    [HttpGet("system")]
    [ProducesResponseType(typeof(SystemSettingsDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public IActionResult GetSystemSettings()
    {
        try
        {
            lock (SettingsLock)
            {
                DateTimeOffset? updatedAt = ApplyPersistedSettingsIfPresentLocked();
                return Ok(BuildDto(updatedAt));
            }
        }
        catch (ControlPlanePersistenceException ex)
        {
            _logger.LogError(ex, "Control-plane persistence unavailable while reading system settings.");
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Control-Plane Persistence Unavailable",
                Detail = "PostgreSQL control-plane persistence is unavailable. Operation failed closed.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    /// <summary>
    /// Validates, applies to live runtime options, and atomically persists SIEM system settings.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsManage)]
    [HttpPut("system")]
    [ProducesResponseType(typeof(SystemSettingsDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public IActionResult UpdateSystemSettings([FromBody] UpdateSystemSettingsRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid System Settings Payload",
                Detail = "System settings update payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request.AdvisoryMinRetentionDays.HasValue && request.AdvisoryMinRetentionDays.Value < 0)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Advisory Minimum Retention",
                Detail = "AdvisoryMinRetentionDays must be >= 0 (0 disables the advisory warning).",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request.MaxWormRetentionDays.HasValue &&
            (request.MaxWormRetentionDays.Value < MinWormRetentionDays || request.MaxWormRetentionDays.Value > AbsoluteMaxWormRetentionDays))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Max WORM Retention",
                Detail = $"MaxWormRetentionDays must be between {MinWormRetentionDays} and {AbsoluteMaxWormRetentionDays} days.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        // Retention limits and floor validation are resolved inside SettingsLock after loading persisted policy.

        if (request.AlertRiskThreshold.HasValue &&
            (double.IsNaN(request.AlertRiskThreshold.Value) ||
             double.IsInfinity(request.AlertRiskThreshold.Value) ||
             request.AlertRiskThreshold.Value < MinAlertRiskThreshold ||
             request.AlertRiskThreshold.Value > MaxAlertRiskThreshold))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Alert Risk Threshold",
                Detail = $"AlertRiskThreshold must be between {MinAlertRiskThreshold:F0} and {MaxAlertRiskThreshold:F0}.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        ThreatDefenseMode? parsedDefenseMode = null;
        if (request.DefenseMode != null)
        {
            if (!TryParseDefenseMode(request.DefenseMode, out var mode))
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Defense Mode",
                    Detail = "DefenseMode must be one of: AuditOnly, ActiveBlock, Disabled.",
                    Status = StatusCodes.Status400BadRequest
                });
            }

            parsedDefenseMode = mode;
        }

        string? nextAppName = null;
        if (request.ApplicationName != null)
        {
            nextAppName = request.ApplicationName.Trim();
            if (string.IsNullOrWhiteSpace(nextAppName) || nextAppName.Length > 128)
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Application Name",
                    Detail = "ApplicationName must be between 1 and 128 characters.",
                    Status = StatusCodes.Status400BadRequest
                });
            }
        }

        string? nextEnvironment = null;
        if (request.Environment != null)
        {
            nextEnvironment = request.Environment.Trim();
            if (string.IsNullOrWhiteSpace(nextEnvironment) || nextEnvironment.Length > 64)
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Environment",
                    Detail = "Environment must be between 1 and 64 characters.",
                    Status = StatusCodes.Status400BadRequest
                });
            }
        }

        string? nextNtpHost = null;
        if (request.NtpServerHost != null)
        {
            nextNtpHost = request.NtpServerHost.Trim();
            if (string.IsNullOrWhiteSpace(nextNtpHost) || nextNtpHost.Length > 253 || nextNtpHost.Any(char.IsWhiteSpace))
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid NTP Server Host",
                    Detail = "NtpServerHost must be a non-empty hostname without whitespace.",
                    Status = StatusCodes.Status400BadRequest
                });
            }
        }

        string? nextDisplayCalendar = null;
        if (request.DisplayCalendar != null)
        {
            if (!DisplayCalendarSystems.TryNormalizeCalendar(request.DisplayCalendar, out var normalizedCal))
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Display Calendar",
                    Detail = $"DisplayCalendar must be one of: {string.Join(", ", DisplayCalendarSystems.SupportedCalendars)}.",
                    Status = StatusCodes.Status400BadRequest
                });
            }

            nextDisplayCalendar = normalizedCal;
        }

        string? nextDisplayTimeZone = null;
        if (request.DisplayTimeZone != null)
        {
            if (!DisplayCalendarSystems.TryResolveTimeZone(request.DisplayTimeZone, out var normalizedTz, out _))
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Display Timezone",
                    Detail = "DisplayTimeZone must be a valid IANA or system timezone identifier (e.g. UTC, Asia/Bangkok, Europe/Berlin).",
                    Status = StatusCodes.Status400BadRequest
                });
            }

            nextDisplayTimeZone = normalizedTz;
        }

        string[]? normalizedCorsOrigins = null;
        if (request.CorsOrigins != null)
        {
            var validatedOrigins = new System.Collections.Generic.List<string>();
            foreach (var rawOrigin in request.CorsOrigins)
            {
                if (string.IsNullOrWhiteSpace(rawOrigin))
                {
                    continue;
                }

                string trimmed = rawOrigin.Trim().TrimEnd('/');
                if (string.Equals(trimmed, "*", StringComparison.Ordinal) ||
                    !Uri.TryCreate(trimmed, UriKind.Absolute, out var originUri) ||
                    (!string.Equals(originUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                     !string.Equals(originUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
                {
                    return BadRequest(new ProblemDetails
                    {
                        Title = "Invalid CORS Origin",
                        Detail = $"CORS origin '{rawOrigin}' must be an explicit http:// or https:// origin (wildcards are prohibited).",
                        Status = StatusCodes.Status400BadRequest
                    });
                }

                validatedOrigins.Add(trimmed);
            }

            normalizedCorsOrigins = validatedOrigins
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        RetentionPolicyGate.Gate.Wait();
        try
        {
            lock (SettingsLock)
            {
                // Recover any pending shortening completion outcome from a prior interrupted save.
                RecoverPendingShorteningCompletionLocked();
                // Ensure any prior persisted values are loaded before merging partial updates.
                ApplyPersistedSettingsIfPresentLocked();

                int previousRetention = _tumLogOptions.WormRetentionDays;
                string resolvedAppName = nextAppName ?? _tumLogOptions.ApplicationName;
                string resolvedEnv = nextEnvironment ?? _tumLogOptions.Environment;
                double resolvedRisk = request.AlertRiskThreshold ?? _siemOptions.AlertRiskThreshold;
                bool resolvedPii = request.EnableAutoPiiMasking ?? _tumLogOptions.EnableAutoPiiMasking;
                bool resolvedThreat = request.EnableThreatDetection ?? _tumLogOptions.EnableThreatDetection;
                bool resolvedMerkle = request.EnableMerkleChaining ?? _tumLogOptions.EnableMerkleChaining;
                int resolvedRetention = request.WormRetentionDays ?? _tumLogOptions.WormRetentionDays;
                string resolvedPolicyName = !string.IsNullOrWhiteSpace(request.RetentionPolicyName)
                    ? request.RetentionPolicyName.Trim()
                    : _siemOptions.RetentionPolicyName;
                int resolvedAdvisory = request.AdvisoryMinRetentionDays ?? Math.Max(0, _siemOptions.AdvisoryMinRetentionDays);
                int resolvedMaxRetention = Math.Clamp(request.MaxWormRetentionDays ?? _siemOptions.MaxWormRetentionDays, MinWormRetentionDays, AbsoluteMaxWormRetentionDays);
                bool resolvedEnforceFloor = request.EnforcePolicyFloor ?? _siemOptions.EnforcePolicyFloor;

                if (resolvedRetention < MinWormRetentionDays || resolvedRetention > resolvedMaxRetention)
                {
                    return BadRequest(new ProblemDetails
                    {
                        Title = "Invalid WORM Retention Policy",
                        Detail = $"WormRetentionDays must be between {MinWormRetentionDays} and {resolvedMaxRetention} days.",
                        Status = StatusCodes.Status400BadRequest
                    });
                }

                if (resolvedEnforceFloor && resolvedAdvisory > 0 && resolvedRetention < resolvedAdvisory)
                {
                    return BadRequest(new ProblemDetails
                    {
                        Title = "Policy Floor Enforced",
                        Detail = $"EnforcePolicyFloor is enabled: WormRetentionDays ({resolvedRetention}) cannot be below AdvisoryMinRetentionDays ({resolvedAdvisory}).",
                        Status = StatusCodes.Status400BadRequest
                    });
                }

                if (resolvedRetention < previousRetention && !request.ConfirmRetentionShortening)
                {
                    return BadRequest(new ProblemDetails
                    {
                        Title = "Retention Shortening Confirmation Required",
                        Detail = $"Lowering WormRetentionDays from {previousRetention} to {resolvedRetention} days requires explicit confirmation (ConfirmRetentionShortening=true). Existing WORM ledger files are never purged immediately upon saving.",
                        Status = StatusCodes.Status400BadRequest
                    });
                }

                // Bound consent is checked whatever the direction now is (see ComplianceController).
                if (RetentionPolicyGate.StaleShorteningConsent(previousRetention, resolvedRetention, request.ConfirmedFromRetentionDays, request.ConfirmedToRetentionDays) is { } staleConsent)
                {
                    return Conflict(new ProblemDetails
                    {
                        Title = "Retention Shortening Confirmation Is Stale",
                        Detail = staleConsent,
                        Status = StatusCodes.Status409Conflict
                    });
                }

                // Audit-first: record the shortening attempt before persistence so an unavailable ledger blocks the reduction.
                bool isShortening = resolvedRetention < previousRetention;
                if (isShortening && _ledgerStorage != null)
                {
                    try
                    {
                        _ledgerStorage.AppendEntryAsync(new TumLogEntry
                        {
                            EventName = "WORM.RETENTION.SHORTENING_ATTEMPT",
                            StandardAction = "WORM.RETENTION.SHORTENING_ATTEMPT",
                            Category = LogCategory.AuditTrail,
                            Severity = "Warning",
                            UserId = User?.Identity?.Name ?? "admin",
                            PayloadSanitized = $"Attempting to shorten WORM retention from {previousRetention} to {resolvedRetention} days under policy '{resolvedPolicyName}'.",
                            TimestampUtc = DateTimeOffset.UtcNow
                        }).GetAwaiter().GetResult();
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, "Failed to append WORM.RETENTION.SHORTENING_ATTEMPT audit entry; aborting retention reduction.");
                        return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
                        {
                            Title = "Audit Ledger Unavailable",
                            Detail = "Unable to record WORM.RETENTION.SHORTENING_ATTEMPT audit event; retention reduction aborted.",
                            Status = StatusCodes.Status503ServiceUnavailable
                        });
                    }
                }
                string resolvedNtp = nextNtpHost ?? _tumLogOptions.NtpServerHost;
                ThreatDefenseMode resolvedDefenseMode = parsedDefenseMode ?? _tumLogOptions.DefenseMode;
                string resolvedDisplayCalendar = nextDisplayCalendar ??
                    (DisplayCalendarSystems.TryNormalizeCalendar(_siemOptions.DisplayCalendar, out var existingCal)
                        ? existingCal
                        : DisplayCalendarSystems.DefaultCalendar);
                string resolvedDisplayTimeZone = nextDisplayTimeZone ??
                    (DisplayCalendarSystems.TryResolveTimeZone(_siemOptions.DisplayTimeZone, out var existingTz, out _)
                        ? existingTz
                        : DisplayCalendarSystems.DefaultTimeZone);
                string[] resolvedCors = normalizedCorsOrigins ?? _siemOptions.CorsOrigins ?? Array.Empty<string>();

                DateTimeOffset updatedAt = DateTimeOffset.UtcNow;
                var persisted = new PersistedSystemSettings
                {
                    ApplicationName = resolvedAppName,
                    Environment = resolvedEnv,
                    AlertRiskThreshold = resolvedRisk,
                    EnableAutoPiiMasking = resolvedPii,
                    EnableThreatDetection = resolvedThreat,
                    EnableMerkleChaining = resolvedMerkle,
                    WormRetentionDays = resolvedRetention,
                    RetentionPolicyName = resolvedPolicyName,
                    AdvisoryMinRetentionDays = resolvedAdvisory,
                    MaxWormRetentionDays = resolvedMaxRetention,
                    EnforcePolicyFloor = resolvedEnforceFloor,
                    NtpServerHost = resolvedNtp,
                    DefenseMode = resolvedDefenseMode.ToString(),
                    DisplayCalendar = resolvedDisplayCalendar,
                    DisplayTimeZone = resolvedDisplayTimeZone,
                    CorsOrigins = resolvedCors,
                    UpdatedAtUtc = updatedAt,
                    PendingShorteningPreviousRetention = isShortening ? previousRetention : null,
                    PendingShorteningTargetRetention = isShortening ? resolvedRetention : null,
                    PendingShorteningPolicyName = isShortening ? resolvedPolicyName : null
                };

                if (_controlPlaneStore != null)
                {
                    string json = ServerAotJson.Serialize(persisted, IndentedJsonOptions);
                    _controlPlaneStore.UpsertSettingJson(SystemSettingsKey, json, User?.Identity?.Name, updatedAt);
                }

                _tumLogOptions.ApplicationName = resolvedAppName;
                _siemOptions.ApplicationName = resolvedAppName;
                _tumLogOptions.Environment = resolvedEnv;
                _siemOptions.Environment = resolvedEnv;
                _siemOptions.AlertRiskThreshold = resolvedRisk;
                _tumLogOptions.EnableAutoPiiMasking = resolvedPii;
                _siemOptions.EnableAutoPiiMasking = resolvedPii;
                _tumLogOptions.EnableThreatDetection = resolvedThreat;
                _siemOptions.EnableThreatDetection = resolvedThreat;
                _tumLogOptions.EnableMerkleChaining = resolvedMerkle;
                _siemOptions.EnableMerkleChaining = resolvedMerkle;
                _tumLogOptions.WormRetentionDays = resolvedRetention;
                _siemOptions.WormRetentionDays = resolvedRetention;
                _siemOptions.RetentionPolicyName = resolvedPolicyName;
                _siemOptions.AdvisoryMinRetentionDays = resolvedAdvisory;
                _siemOptions.MaxWormRetentionDays = resolvedMaxRetention;
                _siemOptions.EnforcePolicyFloor = resolvedEnforceFloor;
                _tumLogOptions.NtpServerHost = resolvedNtp;
                _siemOptions.NtpServerHost = resolvedNtp;
                _tumLogOptions.DefenseMode = resolvedDefenseMode;
                _siemOptions.DisplayCalendar = resolvedDisplayCalendar;
                _siemOptions.DisplayTimeZone = resolvedDisplayTimeZone;
                _siemOptions.CorsOrigins = resolvedCors;

                if (_controlPlaneStore == null)
                {
                    try
                    {
                        PersistSettingsAtomicallyLocked(persisted);
                    }
                    catch
                    {
                        if (isShortening && _ledgerStorage != null)
                        {
                            try
                            {
                                _ledgerStorage.AppendEntryAsync(new TumLogEntry
                                {
                                    EventName = "WORM.RETENTION.SHORTENING_FAILED",
                                    StandardAction = "WORM.RETENTION.SHORTENING_FAILED",
                                    Category = LogCategory.AuditTrail,
                                    Severity = "Error",
                                    UserId = User?.Identity?.Name ?? "admin",
                                    PayloadSanitized = $"Failed to persist WORM retention reduction from {previousRetention} to {resolvedRetention} days under policy '{resolvedPolicyName}'.",
                                    TimestampUtc = DateTimeOffset.UtcNow
                                }).GetAwaiter().GetResult();
                            }
                            catch { }
                        }
                        throw;
                    }
                }

                if (isShortening && _ledgerStorage != null)
                {
                    _ledgerStorage.AppendEntryAsync(new TumLogEntry
                    {
                        EventName = "WORM.RETENTION.SHORTENED",
                        StandardAction = "WORM.RETENTION.SHORTENED",
                        Category = LogCategory.AuditTrail,
                        Severity = "Warning",
                        UserId = User?.Identity?.Name ?? "admin",
                        PayloadSanitized = $"WORM retention shortened from {previousRetention} to {resolvedRetention} days under policy '{resolvedPolicyName}'. Existing ledger files preserved until Gregorian UTC calendar expiration.",
                        TimestampUtc = updatedAt
                    }).GetAwaiter().GetResult();

                    if (_controlPlaneStore == null)
                    {
                        persisted.PendingShorteningPreviousRetention = null;
                        persisted.PendingShorteningTargetRetention = null;
                        persisted.PendingShorteningPolicyName = null;
                        PersistSettingsAtomicallyLocked(persisted);
                    }
                }

                if (_clickHouseRetentionSync != null)
                {
                    int effectiveTarget = resolvedRetention > 0 ? Math.Max(90, resolvedRetention) : 0;
                    bool outOfSync = _clickHouseRetentionSync.LastSyncedRetentionDays is { } lastSynced && lastSynced != effectiveTarget;
                    if (resolvedRetention != previousRetention || _clickHouseRetentionSync.HasPendingSync || outOfSync)
                    {
                        var syncResult = _clickHouseRetentionSync.ApplyRetentionDaysAsync(resolvedRetention).GetAwaiter().GetResult();
                        if (!syncResult.Applied && !syncResult.Skipped)
                        {
                            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
                            {
                                Title = "ClickHouse Retention Sync Failed",
                                Detail = syncResult.ErrorMessage ?? "System settings saved, but ClickHouse MODIFY TTL failed. Retry to synchronize ClickHouse.",
                                Status = StatusCodes.Status503ServiceUnavailable
                            });
                        }
                    }
                }

                _logger.LogInformation(
                    "System settings updated: wormRetentionDays={RetentionDays}, alertRiskThreshold={RiskThreshold}, defenseMode={DefenseMode}",
                    _tumLogOptions.WormRetentionDays,
                    _siemOptions.AlertRiskThreshold,
                    _tumLogOptions.DefenseMode);

                return Ok(BuildDto(updatedAt));
            }
        }
        catch (ControlPlanePersistenceException ex)
        {
            _logger.LogError(ex, "Control-plane persistence unavailable while updating system settings.");
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Control-Plane Persistence Unavailable",
                Detail = "PostgreSQL control-plane persistence is unavailable. Operation failed closed.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        finally
        {
            RetentionPolicyGate.Gate.Release();
        }
    }

    private void RecoverPendingShorteningCompletionLocked()
    {
        if (_controlPlaneStore != null || _ledgerStorage == null || !System.IO.File.Exists(_settingsFilePath))
        {
            return;
        }

        try
        {
            string json = System.IO.File.ReadAllText(_settingsFilePath, Encoding.UTF8);
            var persisted = ServerAotJson.Deserialize<PersistedSystemSettings>(json, IndentedJsonOptions);
            if (persisted?.PendingShorteningPreviousRetention is int prev &&
                persisted.PendingShorteningTargetRetention is int target)
            {
                string policy = persisted.PendingShorteningPolicyName ?? _siemOptions.RetentionPolicyName;
                _ledgerStorage.AppendEntryAsync(new TumLogEntry
                {
                    EventName = "WORM.RETENTION.SHORTENED",
                    StandardAction = "WORM.RETENTION.SHORTENED",
                    Category = LogCategory.AuditTrail,
                    Severity = "Warning",
                    UserId = User?.Identity?.Name ?? "admin",
                    PayloadSanitized = $"Recovered completion audit: WORM retention shortened from {prev} to {target} days under policy '{policy}'.",
                    TimestampUtc = DateTimeOffset.UtcNow
                }).GetAwaiter().GetResult();

                persisted.PendingShorteningPreviousRetention = null;
                persisted.PendingShorteningTargetRetention = null;
                persisted.PendingShorteningPolicyName = null;
                PersistSettingsAtomicallyLocked(persisted);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Pending WORM retention shortening completion recovery will retry on next settings access.");
        }
    }

    private SystemSettingsDto BuildDto(DateTimeOffset? updatedAtUtc)
    {
        int retentionDays = _tumLogOptions.WormRetentionDays;
        int advisoryMin = Math.Max(0, _siemOptions.AdvisoryMinRetentionDays);
        string? retentionWarning = advisoryMin > 0 && retentionDays < advisoryMin
            ? $"Warning: WORM retention ({retentionDays}d) is below advisory minimum ({advisoryMin}d) for policy '{_siemOptions.RetentionPolicyName}'."
            : null;

        (double? diskUsagePct, string? diskAlert, double? estDaysRemaining) = InspectDiskCapacity();
        string? clockSkewWarning = InspectClockSkew();

        return new()
        {
            ApplicationName = _tumLogOptions.ApplicationName,
            Environment = _tumLogOptions.Environment,
            AlertRiskThreshold = _siemOptions.AlertRiskThreshold,
            EnableAutoPiiMasking = _tumLogOptions.EnableAutoPiiMasking,
            EnableThreatDetection = _tumLogOptions.EnableThreatDetection,
            EnableMerkleChaining = _tumLogOptions.EnableMerkleChaining,
            WormRetentionDays = retentionDays,
            RetentionPolicyName = _siemOptions.RetentionPolicyName,
            AdvisoryMinRetentionDays = advisoryMin,
            MaxWormRetentionDays = Math.Clamp(_siemOptions.MaxWormRetentionDays, MinWormRetentionDays, AbsoluteMaxWormRetentionDays),
            EnforcePolicyFloor = _siemOptions.EnforcePolicyFloor,
            HotSearchRetentionDays = _clickHouseOptions?.RetentionDays ?? 90,
            OtTelemetryRetentionDays = _clickHouseOptions?.OtTelemetryRetentionDays ?? 90,
            RetentionWarning = retentionWarning,
            DiskUsagePercent = diskUsagePct,
            DiskWatermarkAlert = diskAlert,
            EstimatedDaysRemaining = estDaysRemaining,
            ClockSkewWarning = clockSkewWarning,
            LedgerCalendarBasis = "Gregorian UTC (tumlog_yyyyMMdd.jsonl)",
            NtpServerHost = _tumLogOptions.NtpServerHost,
            DefenseMode = _tumLogOptions.DefenseMode.ToString(),
            DisplayCalendar = DisplayCalendarSystems.TryNormalizeCalendar(_siemOptions.DisplayCalendar, out var normCal)
                ? normCal
                : DisplayCalendarSystems.DefaultCalendar,
            DisplayTimeZone = DisplayCalendarSystems.TryResolveTimeZone(_siemOptions.DisplayTimeZone, out var normTz, out _)
                ? normTz
                : DisplayCalendarSystems.DefaultTimeZone,
            CorsOrigins = _siemOptions.CorsOrigins ?? Array.Empty<string>(),
            UpdatedAtUtc = updatedAtUtc
        };
    }

    private (double? DiskUsagePercent, string? WatermarkAlert, double? EstimatedDaysRemaining) InspectDiskCapacity()
    {
        try
        {
            if (_diskProbe != null)
            {
                var reading = _diskProbe.ReadWormDiskUsageAsync().GetAwaiter().GetResult();
                if (!reading.Supported || !reading.UsedPercent.HasValue)
                {
                    return (null, null, null);
                }

                double usedPctFromProbe = reading.UsedPercent.Value;
                string? alertFromProbe = FormatWatermarkAlert(usedPctFromProbe);
                return (usedPctFromProbe, alertFromProbe, reading.EstimatedDaysRemaining);
            }

            string? dir = Path.GetDirectoryName(_settingsFilePath);
            if (string.IsNullOrWhiteSpace(dir)) return (null, null, null);
            string fullDir = Path.GetFullPath(dir);
            DriveInfo? drive = ResolveDriveForPath(fullDir);
            if (drive == null || !drive.IsReady || drive.TotalSize <= 0) return (null, null, null);

            double usedPct = Math.Round((double)(drive.TotalSize - drive.AvailableFreeSpace) / drive.TotalSize * 100.0, 1);
            string? alert = FormatWatermarkAlert(usedPct);

            double? estDays = null;
            if (Directory.Exists(fullDir))
            {
                var ledgerFiles = Directory.GetFiles(fullDir, "tumlog_*.jsonl");
                if (ledgerFiles.Length > 0)
                {
                    long totalBytes = ledgerFiles.Sum(f => new FileInfo(f).Length);
                    double avgDailyBytes = (double)totalBytes / ledgerFiles.Length;
                    if (avgDailyBytes > 0)
                    {
                        estDays = Math.Round(drive.AvailableFreeSpace / avgDailyBytes, 1);
                    }
                }
            }

            return (usedPct, alert, estDays);
        }
        catch
        {
            return (null, null, null);
        }
    }

    private static string? FormatWatermarkAlert(double usedPct) =>
        usedPct >= 85.0
            ? $"CRITICAL: Storage volume usage at {usedPct:F1}% (>= 85%). WORM files will not be silently evicted; expand storage."
            : (usedPct >= 75.0
                ? $"WARNING: Storage volume usage at {usedPct:F1}% (>= 75%). Plan capacity expansion."
                : null);

    private static DriveInfo? ResolveDriveForPath(string fullPath)
    {
        DriveInfo? best = null;
        int bestLen = -1;
        StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string normalizedPath = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;

        foreach (var d in DriveInfo.GetDrives())
        {
            string mountRoot = d.RootDirectory.FullName;
            string normalizedMount = mountRoot.Length > 1
                ? mountRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar
                : mountRoot;
            if (normalizedPath.StartsWith(normalizedMount, cmp) && normalizedMount.Length > bestLen)
            {
                best = d;
                bestLen = normalizedMount.Length;
            }
        }

        if (best != null) return best;
        string? root = Path.GetPathRoot(fullPath);
        return string.IsNullOrWhiteSpace(root) ? null : new DriveInfo(root);
    }

    private string? InspectClockSkew()
    {
        if (_timeSync == null) return null;
        try
        {
            var status = _timeSync.Current;
            if (status == null) return null;
            if (!status.Synchronized)
            {
                return $"NTP time sync not synchronized (host: {status.Server}); Gregorian UTC ledger ordering may experience clock skew.";
            }
            if (status.Offset.HasValue && Math.Abs(status.Offset.Value.TotalMilliseconds) > 5000.0)
            {
                return $"Clock skew detected ({status.Offset.Value.TotalMilliseconds:F0} ms offset vs {status.Server}).";
            }
            return null;
        }
        catch
        {
            return null;
        }
    }

    private static bool TryParseDefenseMode(string raw, out ThreatDefenseMode mode)
    {
        string trimmed = raw.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || int.TryParse(trimmed, out _))
        {
            mode = default;
            return false;
        }

        return Enum.TryParse(trimmed, ignoreCase: true, out mode) && Enum.IsDefined(typeof(ThreatDefenseMode), mode);
    }

    private static string ResolveSettingsFilePath(string? tumStorageDir, string? siemStorageDir)
    {
        string rawDir = !string.IsNullOrWhiteSpace(tumStorageDir)
            ? tumStorageDir.Trim()
            : (!string.IsNullOrWhiteSpace(siemStorageDir) ? siemStorageDir.Trim() : "tum_logs");

        string fullDir = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        return Path.Combine(fullDir, SettingsFileName);
    }

    private DateTimeOffset? ApplyPersistedSettingsIfPresentLocked()
    {
        if (_controlPlaneStore != null)
        {
            var record = _controlPlaneStore.LoadSettingJson(SystemSettingsKey);
            if (record == null || string.IsNullOrWhiteSpace(record.SettingValueJson))
            {
                return null;
            }

            var persistedFromStore = ServerAotJson.Deserialize<PersistedSystemSettings>(record.SettingValueJson, IndentedJsonOptions);
            if (persistedFromStore == null)
            {
                return record.UpdatedAtUtc;
            }

            ApplyPersistedSettingsRecordLocked(persistedFromStore);
            return persistedFromStore.UpdatedAtUtc ?? record.UpdatedAtUtc;
        }

        if (!System.IO.File.Exists(_settingsFilePath))
        {
            return null;
        }

        try
        {
            string json = System.IO.File.ReadAllText(_settingsFilePath, Encoding.UTF8);
            var persisted = ServerAotJson.Deserialize<PersistedSystemSettings>(json, IndentedJsonOptions);
            if (persisted == null)
            {
                return null;
            }

            ApplyPersistedSettingsRecordLocked(persisted);
            return persisted.UpdatedAtUtc;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load persisted system settings from {Path}.", _settingsFilePath);
            return null;
        }
    }

    private void ApplyPersistedSettingsRecordLocked(PersistedSystemSettings persisted)
    {
        if (!string.IsNullOrWhiteSpace(persisted.ApplicationName))
        {
            _tumLogOptions.ApplicationName = persisted.ApplicationName.Trim();
            _siemOptions.ApplicationName = _tumLogOptions.ApplicationName;
        }

        if (!string.IsNullOrWhiteSpace(persisted.Environment))
        {
            _tumLogOptions.Environment = persisted.Environment.Trim();
            _siemOptions.Environment = _tumLogOptions.Environment;
        }

        if (persisted.AlertRiskThreshold is >= MinAlertRiskThreshold and <= MaxAlertRiskThreshold)
        {
            _siemOptions.AlertRiskThreshold = persisted.AlertRiskThreshold.Value;
        }

        if (persisted.EnableAutoPiiMasking.HasValue)
        {
            _tumLogOptions.EnableAutoPiiMasking = persisted.EnableAutoPiiMasking.Value;
            _siemOptions.EnableAutoPiiMasking = persisted.EnableAutoPiiMasking.Value;
        }

        if (persisted.EnableThreatDetection.HasValue)
        {
            _tumLogOptions.EnableThreatDetection = persisted.EnableThreatDetection.Value;
            _siemOptions.EnableThreatDetection = persisted.EnableThreatDetection.Value;
        }

        if (persisted.EnableMerkleChaining.HasValue)
        {
            _tumLogOptions.EnableMerkleChaining = persisted.EnableMerkleChaining.Value;
            _siemOptions.EnableMerkleChaining = persisted.EnableMerkleChaining.Value;
        }

        if (persisted.MaxWormRetentionDays is >= MinWormRetentionDays and <= AbsoluteMaxWormRetentionDays)
        {
            _siemOptions.MaxWormRetentionDays = persisted.MaxWormRetentionDays.Value;
        }

        if (persisted.AdvisoryMinRetentionDays >= 0)
        {
            _siemOptions.AdvisoryMinRetentionDays = persisted.AdvisoryMinRetentionDays.Value;
        }

        if (persisted.EnforcePolicyFloor.HasValue)
        {
            _siemOptions.EnforcePolicyFloor = persisted.EnforcePolicyFloor.Value;
        }

        if (!string.IsNullOrWhiteSpace(persisted.RetentionPolicyName))
        {
            _siemOptions.RetentionPolicyName = persisted.RetentionPolicyName.Trim();
        }

        int maxCap = Math.Clamp(_siemOptions.MaxWormRetentionDays, MinWormRetentionDays, AbsoluteMaxWormRetentionDays);
        if (persisted.WormRetentionDays >= MinWormRetentionDays && persisted.WormRetentionDays <= maxCap)
        {
            _tumLogOptions.WormRetentionDays = persisted.WormRetentionDays.Value;
            _siemOptions.WormRetentionDays = persisted.WormRetentionDays.Value;
        }

        if (!string.IsNullOrWhiteSpace(persisted.NtpServerHost))
        {
            _tumLogOptions.NtpServerHost = persisted.NtpServerHost.Trim();
            _siemOptions.NtpServerHost = _tumLogOptions.NtpServerHost;
        }

        if (!string.IsNullOrWhiteSpace(persisted.DefenseMode) &&
            TryParseDefenseMode(persisted.DefenseMode, out var mode))
        {
            _tumLogOptions.DefenseMode = mode;
        }

        if (!string.IsNullOrWhiteSpace(persisted.DisplayCalendar) &&
            DisplayCalendarSystems.TryNormalizeCalendar(persisted.DisplayCalendar, out var persistedCal))
        {
            _siemOptions.DisplayCalendar = persistedCal;
        }

        if (!string.IsNullOrWhiteSpace(persisted.DisplayTimeZone) &&
            DisplayCalendarSystems.TryResolveTimeZone(persisted.DisplayTimeZone, out var persistedTz, out _))
        {
            _siemOptions.DisplayTimeZone = persistedTz;
        }

        if (persisted.CorsOrigins != null)
        {
            _siemOptions.CorsOrigins = persisted.CorsOrigins;
        }
    }

    private void PersistSettingsAtomicallyLocked(PersistedSystemSettings settings)
    {
        string? dir = Path.GetDirectoryName(_settingsFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_settingsFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(ServerAotJson.Serialize(settings, IndentedJsonOptions));
            using (var fs = new FileStream(
                       tempPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 4096,
                       options: FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            System.IO.File.Move(tempPath, _settingsFilePath, overwrite: true);
        }
        finally
        {
            if (System.IO.File.Exists(tempPath))
            {
                try { System.IO.File.Delete(tempPath); } catch { }
            }
        }
    }
}

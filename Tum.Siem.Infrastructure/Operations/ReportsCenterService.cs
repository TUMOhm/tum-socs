// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Reports Center service managing Tiptap JSON AST templates, scheduled Email/S3 delivery, and WORM-audited
/// delivery runs. One instance serves one tenant and must be called inside that tenant's scope.
/// Uses <see cref="IControlPlaneStore"/> when PostgreSQL is configured, or <see cref="JsonFileStoreHelper"/>
/// standalone JSON files under <see cref="SiemServerOptions.StorageDirectory"/>.
/// </summary>
public sealed partial class ReportsCenterService : IReportsCenterService
{
    private const string TemplatesFileName = "reports_center_templates.json";
    private const string SchedulesFileName = "reports_center_schedules.json";
    private const string DeliveriesFileName = "reports_center_deliveries.json";
    private const int MaxCustomTemplates = 100;
    private const int MaxSchedules = 50;
    private const int MaxDeliveryRunsRetained = 200;
    private const int MaxRecipients = 20;
    private const int MaxPendingAuditEntries = 1000;
    private static readonly TimeSpan AuditTimeout = TimeSpan.FromSeconds(5);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly string _templatesPath;
    private readonly string _schedulesPath;
    private readonly string _deliveriesPath;
    private readonly IPersonaReportService _personaReports;
    private readonly IControlPlaneStore? _store;
    private readonly ITamperProofLogStorage? _wormLedger;
    private readonly IAlertChannelManagerService? _alertChannels;
    private readonly ISmtpDeliveryClient? _smtpClient;
    private readonly WormArchiveOptions _wormArchiveOptions;
    private readonly TimeProvider _time;
    private readonly ILogger<ReportsCenterService> _logger;
    private readonly object _lock = new();

    private readonly string _tenantId;
    private readonly HttpClient? _s3HttpClient;
    private readonly ConcurrentQueue<TumLogEntry> _pendingAudit = new();

    // Replaced as a whole, and only after the new state is stored, so memory never shows a change that was not saved.
    private List<ReportTemplateDto> _templates = new();
    private List<ReportScheduleDto> _schedules = new();
    private List<ReportDeliveryRunDto> _deliveries = new();
    private bool _loaded;

    public ReportsCenterService(
        IOptions<SiemServerOptions> serverOptions,
        IPersonaReportService personaReports,
        IControlPlaneStore? controlPlaneStore = null,
        ITamperProofLogStorage? wormLedger = null,
        IAlertChannelManagerService? alertChannels = null,
        ISmtpDeliveryClient? smtpClient = null,
        IOptions<WormArchiveOptions>? wormArchiveOptions = null,
        TimeProvider? timeProvider = null,
        ILogger<ReportsCenterService>? logger = null,
        string tenantId = TenantIds.Default,
        HttpClient? s3HttpClient = null)
    {
        var opts = serverOptions?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);

        _templatesPath = Path.Combine(storageDir, TemplatesFileName);
        _schedulesPath = Path.Combine(storageDir, SchedulesFileName);
        _deliveriesPath = Path.Combine(storageDir, DeliveriesFileName);
        _personaReports = personaReports ?? throw new ArgumentNullException(nameof(personaReports));
        _store = controlPlaneStore;
        _wormLedger = wormLedger;
        _alertChannels = alertChannels;
        _smtpClient = smtpClient;
        _wormArchiveOptions = wormArchiveOptions?.Value ?? new WormArchiveOptions();
        _time = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<ReportsCenterService>.Instance;
        _tenantId = tenantId;
        _s3HttpClient = s3HttpClient;
    }

    public Task<ReportsCenterOverviewDto> GetOverviewAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            EnsureLoadedNoLock();
            var overview = new ReportsCenterOverviewDto
            {
                Templates = _templates.OrderByDescending(t => t.IsBuiltIn).ThenByDescending(t => t.UpdatedAtUtc).ToList(),
                Schedules = _schedules.OrderByDescending(s => s.UpdatedAtUtc).ToList(),
                RecentDeliveries = _deliveries.OrderByDescending(d => d.ExecutedAtUtc).Take(50).ToList(),
                SmtpConfigured = FindSmtpChannel() != null,
                S3ArchiveConfigured = _wormArchiveOptions.IsConfigured,
                AvailableFontPresets = new List<string>(ReportFontPresets.All),
                AvailableKpiKeys = TiptapAstValidator.AllowedKpiKeys.OrderBy(k => k, StringComparer.Ordinal).ToList()
            };
            return Task.FromResult(overview);
        }
    }

    public IReadOnlyList<ReportTemplateDto> ListTemplates()
    {
        lock (_lock)
        {
            EnsureLoadedNoLock();
            return _templates.OrderByDescending(t => t.IsBuiltIn).ThenByDescending(t => t.UpdatedAtUtc).ToList();
        }
    }

    public ReportTemplateDto? GetTemplate(string templateId)
    {
        if (string.IsNullOrWhiteSpace(templateId)) return null;
        lock (_lock)
        {
            EnsureLoadedNoLock();
            return _templates.FirstOrDefault(t => string.Equals(t.TemplateId, templateId, StringComparison.Ordinal));
        }
    }

    public async Task<ReportTemplateDto> CreateTemplateAsync(SaveReportTemplateRequest request, string actorUsername, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateTemplateRequest(request);

        string actor = NormalizeActor(actorUsername);
        DateTimeOffset now = _time.GetUtcNow();
        var created = new ReportTemplateDto
        {
            TemplateId = $"tpl-{Guid.NewGuid():N}"[..16],
            Name = request.Name.Trim(),
            Description = (request.Description ?? string.Empty).Trim(),
            Audience = NormalizeAudience(request.Audience),
            FontPreset = request.FontPreset.Trim(),
            WindowDays = Math.Clamp(request.WindowDays, 1, 365),
            Document = request.Document,
            IsBuiltIn = false,
            CreatedBy = actor,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };

        lock (_lock)
        {
            EnsureLoadedNoLock();
            if (_templates.Count(t => !t.IsBuiltIn) >= MaxCustomTemplates)
            {
                throw new InvalidOperationException($"Maximum custom report template limit ({MaxCustomTemplates}) reached.");
            }
            SaveTemplateNoLock(created);
        }

        await AppendAuditAsync("REPORT.TEMPLATE.CREATED", actor, $"Created report template '{created.TemplateId}' ({created.Name})").ConfigureAwait(false);
        return created;
    }

    public async Task<ReportTemplateDto?> UpdateTemplateAsync(string templateId, SaveReportTemplateRequest request, string actorUsername, CancellationToken cancellationToken = default, bool allowEmailDelivery = true)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateTemplateRequest(request);

        string actor = NormalizeActor(actorUsername);
        DateTimeOffset now = _time.GetUtcNow();
        ReportTemplateDto? updated = null;

        lock (_lock)
        {
            EnsureLoadedNoLock();
            int idx = _templates.FindIndex(t => string.Equals(t.TemplateId, templateId, StringComparison.Ordinal));
            if (idx < 0) return null;

            if (!allowEmailDelivery && _schedules.Any(s => string.Equals(s.TemplateId, templateId, StringComparison.Ordinal) && IsEmailChannel(s.DeliveryChannel)))
            {
                throw new UnauthorizedAccessException("Updating a template referenced by an email schedule requires the 'alerts:manage' permission.");
            }

            var existing = _templates[idx];
            if (existing.IsBuiltIn)
            {
                throw new InvalidOperationException("Built-in report templates cannot be changed; save a copy instead.");
            }

            updated = new ReportTemplateDto
            {
                TemplateId = existing.TemplateId,
                Name = request.Name.Trim(),
                Description = (request.Description ?? string.Empty).Trim(),
                Audience = NormalizeAudience(request.Audience),
                FontPreset = request.FontPreset.Trim(),
                WindowDays = Math.Clamp(request.WindowDays, 1, 365),
                Document = request.Document,
                IsBuiltIn = existing.IsBuiltIn,
                CreatedBy = existing.CreatedBy,
                CreatedAtUtc = existing.CreatedAtUtc,
                UpdatedAtUtc = now
            };
            SaveTemplateNoLock(updated);
        }

        await AppendAuditAsync("REPORT.TEMPLATE.UPDATED", actor, $"Updated report template '{updated.TemplateId}' ({updated.Name})").ConfigureAwait(false);
        return updated;
    }

    public async Task<bool> DeleteTemplateAsync(string templateId, string actorUsername, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(templateId)) return false;
        string actor = NormalizeActor(actorUsername);

        lock (_lock)
        {
            EnsureLoadedNoLock();
            var existing = _templates.FirstOrDefault(t => string.Equals(t.TemplateId, templateId, StringComparison.Ordinal));
            if (existing is null) return false;
            if (existing.IsBuiltIn)
            {
                throw new InvalidOperationException("Built-in report templates cannot be deleted.");
            }

            var usedBy = _schedules.Where(s => string.Equals(s.TemplateId, templateId, StringComparison.Ordinal)).Select(s => $"'{s.Name}'").ToList();
            if (usedBy.Count > 0)
            {
                throw new InvalidOperationException($"This template is used by {usedBy.Count} schedule(s): {string.Join(", ", usedBy)}. Delete or change them first.");
            }

            var remaining = _templates.Where(t => !ReferenceEquals(t, existing)).ToList();
            if (_store != null)
            {
                _store.DeleteReportTemplate(templateId);
            }
            else
            {
                SaveFile(_templatesPath, remaining);
            }
            _templates = remaining;
        }

        await AppendAuditAsync("REPORT.TEMPLATE.DELETED", actor, $"Deleted report template '{templateId}'").ConfigureAwait(false);
        return true;
    }

    public IReadOnlyList<ReportScheduleDto> ListSchedules()
    {
        lock (_lock)
        {
            EnsureLoadedNoLock();
            return _schedules.OrderByDescending(s => s.UpdatedAtUtc).ToList();
        }
    }

    public async Task<ReportScheduleDto> CreateScheduleAsync(SaveReportScheduleRequest request, string actorUsername, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        List<string> recipients = ValidateScheduleRequest(request);

        string actor = NormalizeActor(actorUsername);
        DateTimeOffset now = _time.GetUtcNow();

        ReportScheduleDto created;
        lock (_lock)
        {
            EnsureLoadedNoLock();
            EnsureTemplateExistsNoLock(request.TemplateId);
            if (_schedules.Count >= MaxSchedules)
            {
                throw new InvalidOperationException($"Maximum report schedule limit ({MaxSchedules}) reached.");
            }

            created = new ReportScheduleDto
            {
                ScheduleId = $"sch-{Guid.NewGuid():N}"[..16],
                TemplateId = request.TemplateId.Trim(),
                Name = request.Name.Trim(),
                Frequency = request.Frequency.Trim().ToLowerInvariant(),
                DayOfWeek = NormalizeDayOfWeek(request),
                DayOfMonth = NormalizeDayOfMonth(request),
                HourUtc = Math.Clamp(request.HourUtc, 0, 23),
                MinuteUtc = Math.Clamp(request.MinuteUtc, 0, 59),
                Enabled = request.Enabled,
                DeliveryChannel = request.DeliveryChannel.Trim().ToLowerInvariant(),
                EmailRecipients = recipients,
                S3Prefix = SanitizeS3Prefix(request.S3Prefix),
                NextRunAtUtc = request.Enabled ? ComputeNextRunUtc(now, request) : null,
                CreatedBy = actor,
                CreatedAtUtc = now,
                UpdatedAtUtc = now
            };
            SaveScheduleNoLock(created);
        }

        await AppendAuditAsync("REPORT.SCHEDULE.CREATED", actor, $"Created report schedule '{created.ScheduleId}' ({created.Name}, channel={created.DeliveryChannel})").ConfigureAwait(false);
        return created;
    }

    public async Task<ReportScheduleDto?> UpdateScheduleAsync(string scheduleId, SaveReportScheduleRequest request, string actorUsername, CancellationToken cancellationToken = default, bool allowEmailDelivery = true)
    {
        ArgumentNullException.ThrowIfNull(request);
        List<string> recipients = ValidateScheduleRequest(request);

        string actor = NormalizeActor(actorUsername);
        DateTimeOffset now = _time.GetUtcNow();
        ReportScheduleDto? updated;

        lock (_lock)
        {
            EnsureLoadedNoLock();
            EnsureTemplateExistsNoLock(request.TemplateId);
            int idx = _schedules.FindIndex(s => string.Equals(s.ScheduleId, scheduleId, StringComparison.Ordinal));
            if (idx < 0) return null;

            var existing = _schedules[idx];
            if (!allowEmailDelivery && (IsEmailChannel(existing.DeliveryChannel) || IsEmailChannel(request.DeliveryChannel)))
            {
                throw new UnauthorizedAccessException("Updating an email report schedule requires the 'alerts:manage' permission.");
            }
            updated = new ReportScheduleDto
            {
                ScheduleId = existing.ScheduleId,
                TemplateId = request.TemplateId.Trim(),
                Name = request.Name.Trim(),
                Frequency = request.Frequency.Trim().ToLowerInvariant(),
                DayOfWeek = NormalizeDayOfWeek(request),
                DayOfMonth = NormalizeDayOfMonth(request),
                HourUtc = Math.Clamp(request.HourUtc, 0, 23),
                MinuteUtc = Math.Clamp(request.MinuteUtc, 0, 59),
                Enabled = request.Enabled,
                DeliveryChannel = request.DeliveryChannel.Trim().ToLowerInvariant(),
                EmailRecipients = recipients,
                S3Prefix = SanitizeS3Prefix(request.S3Prefix),
                LastRunAtUtc = existing.LastRunAtUtc,
                NextRunAtUtc = request.Enabled ? ComputeNextRunUtc(now, request) : null,
                LastStatus = existing.LastStatus,
                CreatedBy = existing.CreatedBy,
                CreatedAtUtc = existing.CreatedAtUtc,
                UpdatedAtUtc = now
            };
            SaveScheduleNoLock(updated);
        }

        await AppendAuditAsync("REPORT.SCHEDULE.UPDATED", actor, $"Updated report schedule '{updated.ScheduleId}' ({updated.Name})").ConfigureAwait(false);
        return updated;
    }

    public async Task<bool> DeleteScheduleAsync(string scheduleId, string actorUsername, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(scheduleId)) return false;
        string actor = NormalizeActor(actorUsername);

        lock (_lock)
        {
            EnsureLoadedNoLock();
            var existing = _schedules.FirstOrDefault(s => string.Equals(s.ScheduleId, scheduleId, StringComparison.Ordinal));
            if (existing is null) return false;
            var remaining = _schedules.Where(s => !ReferenceEquals(s, existing)).ToList();
            if (_store != null)
            {
                _store.DeleteReportSchedule(scheduleId);
            }
            else
            {
                SaveFile(_schedulesPath, remaining);
            }
            _schedules = remaining;
        }

        await AppendAuditAsync("REPORT.SCHEDULE.DELETED", actor, $"Deleted report schedule '{scheduleId}'").ConfigureAwait(false);
        return true;
    }

    public async Task<ReportDeliveryRunDto> RunScheduleNowAsync(string scheduleId, string actorUsername, CancellationToken cancellationToken = default, bool allowEmailDelivery = true)
        => (await ExecuteScheduleAsync(scheduleId, NormalizeActor(actorUsername), dueAtUtc: null, cancellationToken, allowEmailDelivery).ConfigureAwait(false))!;

    public async Task<int> RunDueSchedulesAsync(CancellationToken cancellationToken = default)
    {
        await FlushPendingAuditAsync().ConfigureAwait(false);

        DateTimeOffset now = _time.GetUtcNow();
        List<string> due;
        lock (_lock)
        {
            EnsureLoadedNoLock();
            due = _schedules.Where(s => s.Enabled && s.NextRunAtUtc <= now).OrderBy(s => s.NextRunAtUtc).Select(s => s.ScheduleId).ToList();
        }

        int executed = 0;
        foreach (string scheduleId in due)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                if (await ExecuteScheduleAsync(scheduleId, "scheduler", now, cancellationToken).ConfigureAwait(false) != null) executed++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // One schedule that cannot be run must not hold back the others.
                _logger.LogError(ex, "Scheduled report '{ScheduleId}' could not be run.", scheduleId);
            }
        }
        return executed;
    }

    /// <summary>
    /// Runs one schedule. The attempt is stored before anything is sent: if it cannot be recorded, nothing goes out.
    /// With <paramref name="dueAtUtc"/> the schedule is moved to its next occurrence after the attempt is stored and before
    /// it is sent: a crash while sending leaves a queued run instead of a repeated delivery. Null when it is no longer due.
    /// </summary>
    // ponytail: the due check is per process, like the rest of this in-memory state; claim the row in SQL before running several replicas.
    private async Task<ReportDeliveryRunDto?> ExecuteScheduleAsync(string scheduleId, string actor, DateTimeOffset? dueAtUtc, CancellationToken cancellationToken, bool allowEmailDelivery = true)
    {
        ReportScheduleDto schedule;
        ReportTemplateDto template;
        ReportDeliveryRunDto run;
        DateTimeOffset now = _time.GetUtcNow();

        string runKey = Guid.NewGuid().ToString("N");

        lock (_lock)
        {
            EnsureLoadedNoLock();
            var found = _schedules.FirstOrDefault(s => string.Equals(s.ScheduleId, scheduleId, StringComparison.Ordinal));
            if (dueAtUtc is { } due)
            {
                if (found is not { Enabled: true, NextRunAtUtc: { } occurrence } || occurrence > due) return null;

                // One id per occurrence: trying it again after a failed save updates the same history row.
                runKey = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture, $"{scheduleId}|{occurrence.UtcTicks}")))).ToLowerInvariant();
            }

            schedule = found ?? throw new KeyNotFoundException($"Report schedule '{scheduleId}' was not found.");
            if (!allowEmailDelivery && IsEmailChannel(schedule.DeliveryChannel))
            {
                throw new UnauthorizedAccessException("Running an email report schedule requires the 'alerts:manage' permission.");
            }
            template = _templates.FirstOrDefault(t => string.Equals(t.TemplateId, schedule.TemplateId, StringComparison.Ordinal))
                ?? throw new KeyNotFoundException($"Report template '{schedule.TemplateId}' was not found.");

            run = new ReportDeliveryRunDto
            {
                RunId = $"run-{runKey}"[..16],
                ScheduleId = schedule.ScheduleId,
                TemplateId = template.TemplateId,
                DeliveryChannel = schedule.DeliveryChannel,
                Status = ReportDeliveryStatuses.Queued,
                Summary = "Delivery started.",
                TriggeredBy = actor,
                ExecutedAtUtc = now
            };
            SaveDeliveryRunNoLock(run);
            if (dueAtUtc is not null)
            {
                // Only now: if either save fails, the schedule is still due and is tried again.
                SaveScheduleNoLock(schedule with { NextRunAtUtc = ComputeNextRunUtc(now, schedule.Frequency, schedule.DayOfWeek, schedule.DayOfMonth, schedule.HourUtc, schedule.MinuteUtc) });
            }
        }

        string status;
        string summary;
        string? artifactLocation = null;
        try
        {
            (status, summary, artifactLocation) = await DeliverAsync(schedule, template, run, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            status = ReportDeliveryStatuses.Failed;
            summary = "Delivery was interrupted; it may not have been completed.";
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Report delivery failed for '{ScheduleId}'.", schedule.ScheduleId);
            status = ReportDeliveryStatuses.Failed;
            summary = $"Delivery failed: {ex.Message}";
        }

        run = run with { Status = status, Summary = summary, ArtifactLocation = artifactLocation };
        lock (_lock)
        {
            try
            {
                SaveDeliveryRunNoLock(run);

                // The schedule may have been edited or deleted while this run was sending: change only the run's own fields.
                var current = _schedules.FirstOrDefault(s => string.Equals(s.ScheduleId, schedule.ScheduleId, StringComparison.Ordinal));
                if (current != null)
                {
                    SaveScheduleNoLock(current with { LastRunAtUtc = now, LastStatus = status });
                }
            }
            catch (Exception ex)
            {
                // The report may already be out. Failing the call here would invite a retry that sends it twice.
                _logger.LogError(ex, "The outcome of report delivery '{RunId}' ({Status}) could not be stored.", run.RunId, status);
                run = run with { Summary = $"{summary} The outcome could not be saved to the delivery history." };
            }
        }

        await AppendAuditAsync("REPORT.DELIVERY.EXECUTED", actor, $"Executed report schedule '{schedule.ScheduleId}' run={run.RunId} status={status}").ConfigureAwait(false);
        return run;
    }

    private async Task<(string Status, string Summary, string? ArtifactLocation)> DeliverAsync(
        ReportScheduleDto schedule, ReportTemplateDto template, ReportDeliveryRunDto run, CancellationToken cancellationToken)
    {
        bool email = string.Equals(schedule.DeliveryChannel, ReportDeliveryChannels.Email, StringComparison.OrdinalIgnoreCase);
        var smtpChannel = email ? FindSmtpChannel() : null;
        if (email && (smtpChannel is null || _smtpClient is null))
        {
            return (ReportDeliveryStatuses.Skipped, "No enabled SMTP Email alert channel is configured.", null);
        }
        if (email && schedule.EmailRecipients.Count == 0)
        {
            return (ReportDeliveryStatuses.Skipped, "No email recipients configured on this schedule.", null);
        }
        if (!email && !_wormArchiveOptions.IsConfigured)
        {
            return (ReportDeliveryStatuses.Skipped, "Archive / S3 export target is not configured (Siem:WormArchive).", null);
        }

        // Rendered once: every channel delivers exactly this text.
        var telemetry = await _personaReports.BuildAsync(template.WindowDays, cancellationToken).ConfigureAwait(false);
        string report = ReportDocumentRenderer.RenderPlainText(template, telemetry);

        if (email)
        {
            await _smtpClient!.SendAsync(
                smtpChannel!.SmtpHost!,
                smtpChannel.SmtpPort ?? 587,
                smtpChannel.SmtpUseTls,
                smtpChannel.SmtpUsername,
                smtpChannel.SmtpPassword,
                string.IsNullOrWhiteSpace(smtpChannel.SmtpFromAddress) ? "tum-siem@localhost" : smtpChannel.SmtpFromAddress,
                schedule.EmailRecipients,
                $"[TUM-OpenSIEM] {template.Name} ({template.WindowDays}d)",
                report,
                cancellationToken).ConfigureAwait(false);
            return (ReportDeliveryStatuses.Sent, $"Delivered '{template.Name}' to {schedule.EmailRecipients.Count} recipient(s) via SMTP.", null);
        }

        // Checked again here: the stored prefix decides where the server writes.
        string prefix = SanitizeS3Prefix(schedule.S3Prefix);
        string fileName = string.Create(CultureInfo.InvariantCulture, $"{template.TemplateId}_{run.ExecutedAtUtc:yyyyMMddTHHmmssZ}_{run.RunId}.txt");
        byte[] payload = Encoding.UTF8.GetBytes(report);
        string location;
        if (_wormArchiveOptions.S3 is { IsConfigured: true } s3)
        {
            using var target = new S3WormArchiveTarget(s3, _s3HttpClient, tenantId: _tenantId, timeProvider: _time);
            location = await target.PutObjectAsync($"{prefix}/{fileName}", payload, "text/plain", cancellationToken).ConfigureAwait(false);
        }
        else
        {
            location = await WriteArchiveFileAsync(prefix, fileName, payload, cancellationToken).ConfigureAwait(false);
        }
        return (ReportDeliveryStatuses.Sent, $"Archived report to '{location}'.", location);
    }

    private async Task<string> WriteArchiveFileAsync(string prefix, string fileName, byte[] payload, CancellationToken cancellationToken)
    {
        string rawArchiveDir = _wormArchiveOptions.ArchiveDirectory!;
        string archiveRoot = Path.IsPathRooted(rawArchiveDir)
            ? Path.GetFullPath(rawArchiveDir)
            : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, rawArchiveDir));
        string root = archiveRoot;
        if (_tenantId != TenantIds.Default)
        {
            root = Path.Combine(root, "tenants", _tenantId);
        }

        string fullPath = Path.GetFullPath(Path.Combine(root, prefix, fileName));
        if (!fullPath.StartsWith(Path.TrimEndingDirectorySeparator(root) + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The report path is outside the archive directory.");
        }

        // The archive directory itself may be a link, but nothing below it: a link there could lead outside or to another tenant.
        string directory = Path.GetDirectoryName(fullPath)!;
        string expected = Path.Combine(DirectoryWormArchiveTarget.ResolveFilesystemPath(archiveRoot), Path.GetRelativePath(archiveRoot, directory));
        if (!string.Equals(expected, DirectoryWormArchiveTarget.ResolveFilesystemPath(directory), OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The report path goes through a link inside the archive directory.");
        }

        Directory.CreateDirectory(directory);
        await using var file = new FileStream(fullPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await file.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        return fullPath;
    }

    public IReadOnlyList<ReportDeliveryRunDto> ListDeliveryRuns(int limit = 50)
    {
        int bounded = Math.Clamp(limit, 1, 200);
        lock (_lock)
        {
            EnsureLoadedNoLock();
            return _deliveries.OrderByDescending(d => d.ExecutedAtUtc).Take(bounded).ToList();
        }
    }

    /// <summary>
    /// Loads the stored state once. A failed load throws and is tried again on the next call: treating it as an empty
    /// store would seed the built-in templates over the user's own.
    /// </summary>
    private void EnsureLoadedNoLock()
    {
        if (_loaded) return;

        var templates = new List<ReportTemplateDto>();
        var schedules = new List<ReportScheduleDto>();
        var deliveries = new List<ReportDeliveryRunDto>();
        var storedIds = new HashSet<string>(StringComparer.Ordinal);
        if (_store != null)
        {
            foreach (var rec in _store.LoadReportTemplates())
            {
                storedIds.Add(rec.TemplateId);
                TiptapDocumentAst? doc = null;
                try
                {
                    doc = AotJson.Deserialize<TiptapDocumentAst>(rec.DocumentJson, JsonOptions);
                }
                catch (JsonException ex)
                {
                    _logger.LogError(ex, "Report template '{TemplateId}' has an unreadable document and is not listed.", rec.TemplateId);
                }

                if (doc != null)
                {
                    templates.Add(new ReportTemplateDto
                    {
                        TemplateId = rec.TemplateId,
                        Name = rec.Name,
                        Description = rec.Description,
                        Audience = rec.Audience,
                        FontPreset = rec.FontPreset,
                        WindowDays = rec.WindowDays,
                        Document = doc,
                        IsBuiltIn = rec.IsBuiltIn,
                        CreatedBy = rec.CreatedBy,
                        CreatedAtUtc = rec.CreatedAtUtc,
                        UpdatedAtUtc = rec.UpdatedAtUtc
                    });
                }
            }

            foreach (var sch in _store.LoadReportSchedules())
            {
                schedules.Add(new ReportScheduleDto
                {
                    ScheduleId = sch.ScheduleId,
                    TemplateId = sch.TemplateId,
                    Name = sch.Name,
                    Frequency = sch.Frequency,
                    DayOfWeek = sch.DayOfWeek,
                    DayOfMonth = sch.DayOfMonth,
                    HourUtc = sch.HourUtc,
                    MinuteUtc = sch.MinuteUtc,
                    Enabled = sch.Enabled,
                    DeliveryChannel = sch.DeliveryChannel,
                    EmailRecipients = sch.EmailRecipients,
                    S3Prefix = sch.S3Prefix,
                    LastRunAtUtc = sch.LastRunAtUtc,
                    NextRunAtUtc = sch.NextRunAtUtc,
                    LastStatus = sch.LastStatus,
                    CreatedBy = sch.CreatedBy,
                    CreatedAtUtc = sch.CreatedAtUtc,
                    UpdatedAtUtc = sch.UpdatedAtUtc
                });
            }

            foreach (var run in _store.LoadRecentReportDeliveryRuns(MaxDeliveryRunsRetained))
            {
                deliveries.Add(new ReportDeliveryRunDto
                {
                    RunId = run.RunId,
                    ScheduleId = run.ScheduleId,
                    TemplateId = run.TemplateId,
                    DeliveryChannel = run.DeliveryChannel,
                    Status = run.Status,
                    Summary = run.Summary,
                    ArtifactLocation = run.ArtifactLocation,
                    TriggeredBy = run.TriggeredBy,
                    ExecutedAtUtc = run.ExecutedAtUtc
                });
            }
        }
        else
        {
            bool templatesOk = JsonFileStoreHelper.TryLoadList(_templatesPath, json => AotJson.Deserialize<List<ReportTemplateDto>>(json, JsonOptions), templates, _logger);
            bool schedulesOk = JsonFileStoreHelper.TryLoadList(_schedulesPath, json => AotJson.Deserialize<List<ReportScheduleDto>>(json, JsonOptions), schedules, _logger);
            bool deliveriesOk = JsonFileStoreHelper.TryLoadList(_deliveriesPath, json => AotJson.Deserialize<List<ReportDeliveryRunDto>>(json, JsonOptions), deliveries, _logger);
            if (!(templatesOk && schedulesOk && deliveriesOk))
            {
                throw new IOException("The Reports Center store could not be read; refusing to overwrite it.");
            }
            storedIds.UnionWith(templates.Select(t => t.TemplateId));
        }

        _templates = templates;
        _schedules = schedules;
        _deliveries = deliveries;
        foreach (var builtIn in BuildBuiltInTemplates(_time.GetUtcNow()).Where(t => !storedIds.Contains(t.TemplateId)))
        {
            SaveTemplateNoLock(builtIn);
        }
        _loaded = true;
    }

    private void SaveTemplateNoLock(ReportTemplateDto dto)
    {
        var next = Upserted(_templates, dto, t => t.TemplateId);
        if (_store != null)
        {
            _store.UpsertReportTemplate(new ControlPlaneReportTemplateRecord
            {
                TemplateId = dto.TemplateId,
                Name = dto.Name,
                Description = dto.Description,
                Audience = dto.Audience,
                FontPreset = dto.FontPreset,
                WindowDays = dto.WindowDays,
                DocumentJson = AotJson.Serialize(dto.Document, JsonOptions),
                IsBuiltIn = dto.IsBuiltIn,
                CreatedBy = dto.CreatedBy,
                CreatedAtUtc = dto.CreatedAtUtc,
                UpdatedAtUtc = dto.UpdatedAtUtc
            });
        }
        else
        {
            SaveFile(_templatesPath, next);
        }
        _templates = next;
    }

    private void SaveScheduleNoLock(ReportScheduleDto dto)
    {
        var next = Upserted(_schedules, dto, s => s.ScheduleId);
        if (_store != null)
        {
            _store.UpsertReportSchedule(new ControlPlaneReportScheduleRecord
            {
                ScheduleId = dto.ScheduleId,
                TemplateId = dto.TemplateId,
                Name = dto.Name,
                Frequency = dto.Frequency,
                DayOfWeek = dto.DayOfWeek,
                DayOfMonth = dto.DayOfMonth,
                HourUtc = dto.HourUtc,
                MinuteUtc = dto.MinuteUtc,
                Enabled = dto.Enabled,
                DeliveryChannel = dto.DeliveryChannel,
                EmailRecipients = dto.EmailRecipients,
                S3Prefix = dto.S3Prefix,
                LastRunAtUtc = dto.LastRunAtUtc,
                NextRunAtUtc = dto.NextRunAtUtc,
                LastStatus = dto.LastStatus,
                CreatedBy = dto.CreatedBy,
                CreatedAtUtc = dto.CreatedAtUtc,
                UpdatedAtUtc = dto.UpdatedAtUtc
            });
        }
        else
        {
            SaveFile(_schedulesPath, next);
        }
        _schedules = next;
    }

    private void SaveDeliveryRunNoLock(ReportDeliveryRunDto dto)
    {
        var next = Upserted(_deliveries, dto, r => r.RunId);
        if (next.Count > MaxDeliveryRunsRetained)
        {
            next = next.OrderByDescending(r => r.ExecutedAtUtc).Take(MaxDeliveryRunsRetained).ToList();
        }
        if (_store != null)
        {
            _store.UpsertReportDeliveryRun(new ControlPlaneReportDeliveryRunRecord
            {
                RunId = dto.RunId,
                ScheduleId = dto.ScheduleId,
                TemplateId = dto.TemplateId,
                DeliveryChannel = dto.DeliveryChannel,
                Status = dto.Status,
                Summary = dto.Summary,
                ArtifactLocation = dto.ArtifactLocation,
                TriggeredBy = dto.TriggeredBy,
                ExecutedAtUtc = dto.ExecutedAtUtc
            });
        }
        else
        {
            SaveFile(_deliveriesPath, next);
        }
        _deliveries = next;
    }

    private static void SaveFile<T>(string path, List<T> records)
        => JsonFileStoreHelper.SaveAtomic(path, records, list => AotJson.Serialize(list, JsonOptions));

    private static List<T> Upserted<T>(List<T> source, T item, Func<T, string> id)
    {
        var next = new List<T>(source);
        int idx = next.FindIndex(x => string.Equals(id(x), id(item), StringComparison.Ordinal));
        if (idx >= 0) next[idx] = item;
        else next.Add(item);
        return next;
    }

    private void EnsureTemplateExistsNoLock(string? templateId)
    {
        if (string.IsNullOrWhiteSpace(templateId) || !_templates.Any(t => string.Equals(t.TemplateId, templateId.Trim(), StringComparison.Ordinal)))
        {
            throw new ArgumentException($"Unknown report template '{templateId}'.");
        }
    }

    private static void ValidateTemplateRequest(SaveReportTemplateRequest request)
    {
        string name = (request.Name ?? string.Empty).Trim();
        if (name.Length == 0 || name.Length > 160)
        {
            throw new ArgumentException("Template name must be between 1 and 160 characters.");
        }

        if (!TiptapAstValidator.IsAllowedFontPreset(request.FontPreset))
        {
            throw new ArgumentException($"Unsupported fontPreset '{request.FontPreset}'.");
        }

        TiptapAstValidator.ValidateOrThrow(request.Document);
    }

    private static List<string> ValidateScheduleRequest(SaveReportScheduleRequest request)
    {
        string name = (request.Name ?? string.Empty).Trim();
        if (name.Length == 0 || name.Length > 160)
        {
            throw new ArgumentException("Schedule name must be between 1 and 160 characters.");
        }

        string freq = (request.Frequency ?? string.Empty).Trim().ToLowerInvariant();
        if (!ReportScheduleFrequencies.All.Contains(freq, StringComparer.Ordinal))
        {
            throw new ArgumentException($"Unsupported frequency '{request.Frequency}'.");
        }

        string channel = (request.DeliveryChannel ?? string.Empty).Trim().ToLowerInvariant();
        if (!ReportDeliveryChannels.All.Contains(channel, StringComparer.Ordinal))
        {
            throw new ArgumentException($"Unsupported deliveryChannel '{request.DeliveryChannel}'.");
        }

        if (request.DayOfWeek is < 0 or > 6)
        {
            throw new ArgumentException("dayOfWeek must be between 0 (Sunday) and 6 (Saturday).");
        }
        if (request.DayOfMonth is < 1 or > 31)
        {
            throw new ArgumentException("dayOfMonth must be between 1 and 31.");
        }

        var recipients = new List<string>();
        foreach (string raw in request.EmailRecipients ?? Enumerable.Empty<string>())
        {
            string trimmed = (raw ?? string.Empty).Trim();
            if (trimmed.Length == 0) continue;
            if (!MailAddress.TryCreate(trimmed, out _))
            {
                throw new ArgumentException($"Invalid email recipient '{trimmed}'.");
            }
            recipients.Add(trimmed);
        }

        if (recipients.Count > MaxRecipients)
        {
            throw new ArgumentException($"A schedule can have at most {MaxRecipients} email recipients, got {recipients.Count}.");
        }

        if (channel == ReportDeliveryChannels.Email && recipients.Count == 0)
        {
            throw new ArgumentException("At least one valid email recipient is required for email delivery.");
        }

        return recipients;
    }

    [GeneratedRegex(@"\A[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafePrefix();

    /// <summary>
    /// Accepts only plain folder names separated by '/': no drive, UNC, backslash or dot segments. "tenants" is where the
    /// archive keeps the other tenants' files.
    /// </summary>
    private static string SanitizeS3Prefix(string? raw)
    {
        string cleaned = (raw ?? string.Empty).Trim().Trim('/');
        if (cleaned.Length == 0) return "reports";
        if (cleaned.Length > 200 || !SafePrefix().IsMatch(cleaned) || string.Equals(cleaned.Split('/')[0], "tenants", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Invalid S3 / archive prefix. Use folder names made of letters, digits, '.', '_' and '-', separated by '/'.");
        }
        return cleaned;
    }

    private static string NormalizeAudience(string? raw)
    {
        string trimmed = (raw ?? string.Empty).Trim().ToLowerInvariant();
        return ReportAudiences.All.Contains(trimmed, StringComparer.Ordinal) ? trimmed : ReportAudiences.Custom;
    }

    private static bool IsEmailChannel(string? channel)
        => string.Equals(channel?.Trim(), ReportDeliveryChannels.Email, StringComparison.OrdinalIgnoreCase);

    private static string NormalizeActor(string? actor)
        => string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();

    private static int? NormalizeDayOfWeek(SaveReportScheduleRequest request)
        => IsFrequency(request.Frequency, ReportScheduleFrequencies.Weekly) ? request.DayOfWeek ?? (int)DayOfWeek.Monday : null;

    private static int? NormalizeDayOfMonth(SaveReportScheduleRequest request)
        => IsFrequency(request.Frequency, ReportScheduleFrequencies.Monthly) ? request.DayOfMonth ?? 1 : null;

    private static bool IsFrequency(string raw, string frequency)
        => string.Equals(raw.Trim(), frequency, StringComparison.OrdinalIgnoreCase);

    private static DateTimeOffset ComputeNextRunUtc(DateTimeOffset now, SaveReportScheduleRequest request)
        => ComputeNextRunUtc(now, request.Frequency, request.DayOfWeek, request.DayOfMonth, Math.Clamp(request.HourUtc, 0, 23), Math.Clamp(request.MinuteUtc, 0, 59));

    /// <summary>The first occurrence after <paramref name="now"/>. A month without the chosen day uses its last day.</summary>
    internal static DateTimeOffset ComputeNextRunUtc(DateTimeOffset now, string frequency, int? dayOfWeek, int? dayOfMonth, int hour, int minute)
    {
        now = now.ToUniversalTime();
        var today = new DateTimeOffset(now.Year, now.Month, now.Day, hour, minute, 0, TimeSpan.Zero);
        if (IsFrequency(frequency, ReportScheduleFrequencies.Weekly))
        {
            var next = today.AddDays(((dayOfWeek ?? (int)DayOfWeek.Monday) - (int)today.DayOfWeek + 7) % 7);
            return next > now ? next : next.AddDays(7);
        }
        if (IsFrequency(frequency, ReportScheduleFrequencies.Monthly))
        {
            DateTimeOffset InMonth(DateTimeOffset first) => first.AddDays(Math.Min(dayOfMonth ?? 1, DateTime.DaysInMonth(first.Year, first.Month)) - 1);
            var firstOfMonth = today.AddDays(1 - today.Day);
            var next = InMonth(firstOfMonth);
            return next > now ? next : InMonth(firstOfMonth.AddMonths(1));
        }
        return today > now ? today : today.AddDays(1);
    }

    private DispatchableAlertChannel? FindSmtpChannel()
    {
        if (_alertChannels is null) return null;
        return _alertChannels.GetEnabledDispatchChannels()
            .FirstOrDefault(c => string.Equals(c.Type, "email", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(c.SmtpHost));
    }

    /// <summary>
    /// Writes the audit entry for a change that is already saved. It does not follow the request's cancellation (a closed
    /// tab must not lose the entry), and an entry that could not be written is kept and tried again.
    /// </summary>
    // ponytail: pending entries live in memory, so a crash before the retry loses them; store them if that matters.
    private async Task AppendAuditAsync(string eventName, string actor, string message)
    {
        if (_wormLedger is null) return;
        await FlushPendingAuditAsync().ConfigureAwait(false);

        var entry = new TumLogEntry
        {
            EventName = eventName,
            StandardAction = eventName,
            Severity = "Info",
            Category = LogCategory.AuditTrail,
            UserId = actor,
            PayloadSanitized = message,
            TimestampUtc = _time.GetUtcNow()
        };
        if (await TryWriteAuditAsync(entry).ConfigureAwait(false)) return;

        if (_pendingAudit.Count >= MaxPendingAuditEntries)
        {
            _logger.LogCritical("Audit entry {EventName} by {Actor} is lost: {Pending} entries are already waiting.", eventName, actor, _pendingAudit.Count);
            return;
        }
        _pendingAudit.Enqueue(entry);
    }

    private async Task FlushPendingAuditAsync()
    {
        while (_pendingAudit.TryDequeue(out var entry))
        {
            if (await TryWriteAuditAsync(entry).ConfigureAwait(false)) continue;
            _pendingAudit.Enqueue(entry);
            return;
        }
    }

    private async Task<bool> TryWriteAuditAsync(TumLogEntry entry)
    {
        try
        {
            using var cts = new CancellationTokenSource(AuditTimeout);
            await _wormLedger!.AppendEntryAsync(entry, cts.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "The audit entry for {EventName} could not be written; it will be tried again.", entry.EventName);
            return false;
        }
    }

    private static List<ReportTemplateDto> BuildBuiltInTemplates(DateTimeOffset now) =>
    [
        new ReportTemplateDto
        {
            TemplateId = "tpl-exec-brief",
            Name = "Board / Executive Security Brief",
            Description = "Plain-language 1-page leadership summary with live risk-appetite KPI chips and decision asks.",
            Audience = ReportAudiences.Executive,
            FontPreset = ReportFontPresets.Sarabun,
            WindowDays = 30,
            IsBuiltIn = true,
            CreatedBy = "system",
            CreatedAtUtc = now,
            UpdatedAtUtc = now,
            Document = new TiptapDocumentAst
            {
                Type = "doc",
                Content =
                [
                    Heading(1, "Executive Security & Compliance Brief"),
                    Paragraph("Prepared from live TUM-OpenSIEM WORM ledger telemetry and endpoint posture baselines."),
                    KpiChip("serious-alerts", 30),
                    KpiChip("overdue-patches", 30),
                    KpiChip("data-leaks-caught", 30),
                    KpiChip("audit-trail", 30),
                    Heading(2, "Key Decisions & Notes"),
                    Paragraph("Review any amber or red indicators above and record leadership sign-off for maintenance windows.")
                ]
            }
        },
        new ReportTemplateDto
        {
            TemplateId = "tpl-itops-remediation",
            Name = "IT / Infra Ops Patch & Asset Checklist",
            Description = "Actionable remediation brief for SME IT teams covering exposed hosts and monitoring coverage.",
            Audience = ReportAudiences.ItOps,
            FontPreset = ReportFontPresets.NotoSansThai,
            WindowDays = 30,
            IsBuiltIn = true,
            CreatedBy = "system",
            CreatedAtUtc = now,
            UpdatedAtUtc = now,
            Document = new TiptapDocumentAst
            {
                Type = "doc",
                Content =
                [
                    Heading(1, "IT Operations Remediation Checklist"),
                    Paragraph("Prioritize overdue actively-exploited vulnerabilities and reconnect silent endpoints."),
                    KpiChip("exposed-systems", 30),
                    KpiChip("overdue-patches", 30),
                    KpiChip("monitoring-coverage", 30),
                    Heading(2, "Maintenance Window Sign-Off"),
                    Paragraph("Document change ticket IDs and verification timestamps below.")
                ]
            }
        },
        new ReportTemplateDto
        {
            TemplateId = "tpl-soc-worm-audit",
            Name = "SOC / Auditor WORM & PDPA Evidence",
            Description = "Technical verification summary for Thai CCA Sec 26 WORM chain integrity and PDPA redaction.",
            Audience = ReportAudiences.Technical,
            FontPreset = ReportFontPresets.IbmPlexSansThai,
            WindowDays = 30,
            IsBuiltIn = true,
            CreatedBy = "system",
            CreatedAtUtc = now,
            UpdatedAtUtc = now,
            Document = new TiptapDocumentAst
            {
                Type = "doc",
                Content =
                [
                    Heading(1, "SOC & Compliance Evidence Appendix"),
                    Paragraph("Tamper-proof WORM ledger verification and automated PII redaction summary."),
                    KpiChip("audit-trail", 30),
                    KpiChip("data-leaks-caught", 30),
                    KpiChip("detections-in-force", 30),
                    Heading(2, "Auditor Attestation"),
                    Paragraph("Attach SHA-256 Merkle verification output and export bundle reference.")
                ]
            }
        }
    ];

    private static TiptapNodeAst Heading(int level, string text) => new()
    {
        Type = "heading",
        Attrs = new TiptapNodeAttrs { Level = level },
        Content = [new TiptapNodeAst { Type = "text", Text = text }]
    };

    private static TiptapNodeAst Paragraph(string text) => new()
    {
        Type = "paragraph",
        Content = [new TiptapNodeAst { Type = "text", Text = text }]
    };

    private static TiptapNodeAst KpiChip(string key, int windowDays) => new()
    {
        Type = "kpiChip",
        Attrs = new TiptapNodeAttrs { KpiKey = key, WindowDays = windowDays }
    };
}

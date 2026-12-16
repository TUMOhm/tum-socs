// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Mail;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Single-tenant Reports Center service (TS-270 OSS scope) managing Tiptap JSON AST templates,
/// scheduled Email/S3 delivery configurations, and WORM-audited delivery runs.
/// Uses <see cref="IControlPlaneStore"/> when PostgreSQL is configured, or <see cref="JsonFileStoreHelper"/>
/// standalone JSON files under <see cref="SiemServerOptions.StorageDirectory"/>.
/// </summary>
public sealed class ReportsCenterService : IReportsCenterService
{
    private const string TemplatesFileName = "reports_center_templates.json";
    private const string SchedulesFileName = "reports_center_schedules.json";
    private const string DeliveriesFileName = "reports_center_deliveries.json";
    private const int MaxCustomTemplates = 100;
    private const int MaxSchedules = 50;
    private const int MaxDeliveryRunsRetained = 200;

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

    private readonly List<ReportTemplateDto> _templates = new();
    private readonly List<ReportScheduleDto> _schedules = new();
    private readonly List<ReportDeliveryRunDto> _deliveries = new();

    public ReportsCenterService(
        IOptions<SiemServerOptions> serverOptions,
        IPersonaReportService personaReports,
        IControlPlaneStore? controlPlaneStore = null,
        ITamperProofLogStorage? wormLedger = null,
        IAlertChannelManagerService? alertChannels = null,
        ISmtpDeliveryClient? smtpClient = null,
        IOptions<WormArchiveOptions>? wormArchiveOptions = null,
        TimeProvider? timeProvider = null,
        ILogger<ReportsCenterService>? logger = null)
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

        LoadAndSeed();
    }

    public Task<ReportsCenterOverviewDto> GetOverviewAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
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
            return _templates.OrderByDescending(t => t.IsBuiltIn).ThenByDescending(t => t.UpdatedAtUtc).ToList();
        }
    }

    public ReportTemplateDto? GetTemplate(string templateId)
    {
        if (string.IsNullOrWhiteSpace(templateId)) return null;
        lock (_lock)
        {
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
            if (_templates.Count(t => !t.IsBuiltIn) >= MaxCustomTemplates)
            {
                throw new InvalidOperationException($"Maximum custom report template limit ({MaxCustomTemplates}) reached.");
            }
            _templates.Add(created);
            PersistTemplateNoLock(created);
        }

        await AppendAuditAsync("REPORT.TEMPLATE.CREATED", actor, $"Created report template '{created.TemplateId}' ({created.Name})", cancellationToken).ConfigureAwait(false);
        return created;
    }

    public async Task<ReportTemplateDto?> UpdateTemplateAsync(string templateId, SaveReportTemplateRequest request, string actorUsername, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateTemplateRequest(request);

        string actor = NormalizeActor(actorUsername);
        DateTimeOffset now = _time.GetUtcNow();
        ReportTemplateDto? updated = null;

        lock (_lock)
        {
            int idx = _templates.FindIndex(t => string.Equals(t.TemplateId, templateId, StringComparison.Ordinal));
            if (idx < 0) return null;

            var existing = _templates[idx];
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
            _templates[idx] = updated;
            PersistTemplateNoLock(updated);
        }

        await AppendAuditAsync("REPORT.TEMPLATE.UPDATED", actor, $"Updated report template '{updated.TemplateId}' ({updated.Name})", cancellationToken).ConfigureAwait(false);
        return updated;
    }

    public async Task<bool> DeleteTemplateAsync(string templateId, string actorUsername, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(templateId)) return false;
        string actor = NormalizeActor(actorUsername);

        lock (_lock)
        {
            var existing = _templates.FirstOrDefault(t => string.Equals(t.TemplateId, templateId, StringComparison.Ordinal));
            if (existing is null) return false;
            if (existing.IsBuiltIn)
            {
                throw new InvalidOperationException("Built-in report templates cannot be deleted.");
            }

            _templates.Remove(existing);
            if (_store != null)
            {
                _store.DeleteReportTemplate(templateId);
            }
            else
            {
                SaveTemplatesFileNoLock();
            }
        }

        await AppendAuditAsync("REPORT.TEMPLATE.DELETED", actor, $"Deleted report template '{templateId}'", cancellationToken).ConfigureAwait(false);
        return true;
    }

    public IReadOnlyList<ReportScheduleDto> ListSchedules()
    {
        lock (_lock)
        {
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
                DayOfWeek = request.DayOfWeek,
                DayOfMonth = request.DayOfMonth,
                HourUtc = Math.Clamp(request.HourUtc, 0, 23),
                MinuteUtc = Math.Clamp(request.MinuteUtc, 0, 59),
                Enabled = request.Enabled,
                DeliveryChannel = request.DeliveryChannel.Trim().ToLowerInvariant(),
                EmailRecipients = recipients,
                S3Prefix = SanitizeS3Prefix(request.S3Prefix),
                NextRunAtUtc = ComputeNextRunUtc(now, request),
                CreatedBy = actor,
                CreatedAtUtc = now,
                UpdatedAtUtc = now
            };
            _schedules.Add(created);
            PersistScheduleNoLock(created);
        }

        await AppendAuditAsync("REPORT.SCHEDULE.CREATED", actor, $"Created report schedule '{created.ScheduleId}' ({created.Name}, channel={created.DeliveryChannel})", cancellationToken).ConfigureAwait(false);
        return created;
    }

    public async Task<ReportScheduleDto?> UpdateScheduleAsync(string scheduleId, SaveReportScheduleRequest request, string actorUsername, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        List<string> recipients = ValidateScheduleRequest(request);

        string actor = NormalizeActor(actorUsername);
        DateTimeOffset now = _time.GetUtcNow();
        ReportScheduleDto? updated;

        lock (_lock)
        {
            EnsureTemplateExistsNoLock(request.TemplateId);
            int idx = _schedules.FindIndex(s => string.Equals(s.ScheduleId, scheduleId, StringComparison.Ordinal));
            if (idx < 0) return null;

            var existing = _schedules[idx];
            updated = new ReportScheduleDto
            {
                ScheduleId = existing.ScheduleId,
                TemplateId = request.TemplateId.Trim(),
                Name = request.Name.Trim(),
                Frequency = request.Frequency.Trim().ToLowerInvariant(),
                DayOfWeek = request.DayOfWeek,
                DayOfMonth = request.DayOfMonth,
                HourUtc = Math.Clamp(request.HourUtc, 0, 23),
                MinuteUtc = Math.Clamp(request.MinuteUtc, 0, 59),
                Enabled = request.Enabled,
                DeliveryChannel = request.DeliveryChannel.Trim().ToLowerInvariant(),
                EmailRecipients = recipients,
                S3Prefix = SanitizeS3Prefix(request.S3Prefix),
                LastRunAtUtc = existing.LastRunAtUtc,
                NextRunAtUtc = ComputeNextRunUtc(now, request),
                LastStatus = existing.LastStatus,
                CreatedBy = existing.CreatedBy,
                CreatedAtUtc = existing.CreatedAtUtc,
                UpdatedAtUtc = now
            };
            _schedules[idx] = updated;
            PersistScheduleNoLock(updated);
        }

        await AppendAuditAsync("REPORT.SCHEDULE.UPDATED", actor, $"Updated report schedule '{updated.ScheduleId}' ({updated.Name})", cancellationToken).ConfigureAwait(false);
        return updated;
    }

    public async Task<bool> DeleteScheduleAsync(string scheduleId, string actorUsername, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(scheduleId)) return false;
        string actor = NormalizeActor(actorUsername);

        lock (_lock)
        {
            var existing = _schedules.FirstOrDefault(s => string.Equals(s.ScheduleId, scheduleId, StringComparison.Ordinal));
            if (existing is null) return false;
            _schedules.Remove(existing);
            if (_store != null)
            {
                _store.DeleteReportSchedule(scheduleId);
            }
            else
            {
                SaveSchedulesFileNoLock();
            }
        }

        await AppendAuditAsync("REPORT.SCHEDULE.DELETED", actor, $"Deleted report schedule '{scheduleId}'", cancellationToken).ConfigureAwait(false);
        return true;
    }

    public async Task<ReportDeliveryRunDto> RunScheduleNowAsync(string scheduleId, string actorUsername, CancellationToken cancellationToken = default)
    {
        string actor = NormalizeActor(actorUsername);
        ReportScheduleDto schedule;
        ReportTemplateDto template;

        lock (_lock)
        {
            schedule = _schedules.FirstOrDefault(s => string.Equals(s.ScheduleId, scheduleId, StringComparison.Ordinal))
                ?? throw new KeyNotFoundException($"Report schedule '{scheduleId}' was not found.");
            template = _templates.FirstOrDefault(t => string.Equals(t.TemplateId, schedule.TemplateId, StringComparison.Ordinal))
                ?? throw new KeyNotFoundException($"Report template '{schedule.TemplateId}' was not found.");
        }

        var telemetry = await _personaReports.BuildAsync(template.WindowDays, cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = _time.GetUtcNow();
        string status;
        string summary;
        string? artifactLocation = null;

        if (string.Equals(schedule.DeliveryChannel, ReportDeliveryChannels.Email, StringComparison.OrdinalIgnoreCase))
        {
            var smtpChannel = FindSmtpChannel();
            if (smtpChannel is null || string.IsNullOrWhiteSpace(smtpChannel.SmtpHost) || _smtpClient is null)
            {
                status = ReportDeliveryStatuses.Skipped;
                summary = "No enabled SMTP Email alert channel is configured.";
            }
            else if (schedule.EmailRecipients.Count == 0)
            {
                status = ReportDeliveryStatuses.Skipped;
                summary = "No email recipients configured on this schedule.";
            }
            else
            {
                try
                {
                    string subject = $"[TUM-OpenSIEM] {template.Name} ({template.WindowDays}d)";
                    string body = BuildPlainTextReportSummary(template, telemetry);
                    string fromAddress = string.IsNullOrWhiteSpace(smtpChannel.SmtpFromAddress)
                        ? "tum-siem@localhost"
                        : smtpChannel.SmtpFromAddress;
                    await _smtpClient.SendAsync(
                        smtpChannel.SmtpHost,
                        smtpChannel.SmtpPort ?? 587,
                        smtpChannel.SmtpUseTls,
                        smtpChannel.SmtpUsername,
                        smtpChannel.SmtpPassword,
                        fromAddress,
                        schedule.EmailRecipients,
                        subject,
                        body,
                        cancellationToken).ConfigureAwait(false);
                    status = ReportDeliveryStatuses.Sent;
                    summary = $"Delivered '{template.Name}' to {schedule.EmailRecipients.Count} recipient(s) via SMTP.";
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Scheduled report email delivery failed for '{ScheduleId}'.", schedule.ScheduleId);
                    status = ReportDeliveryStatuses.Failed;
                    summary = $"SMTP delivery failed: {ex.Message}";
                }
            }
        }
        else
        {
            if (!_wormArchiveOptions.IsConfigured)
            {
                status = ReportDeliveryStatuses.Skipped;
                summary = "Archive / S3 export target is not configured (Siem:WormArchive).";
            }
            else if (!string.IsNullOrWhiteSpace(_wormArchiveOptions.ArchiveDirectory) && _wormArchiveOptions.S3 is not { IsConfigured: true })
            {
                try
                {
                    string prefix = string.IsNullOrWhiteSpace(schedule.S3Prefix) ? "reports" : schedule.S3Prefix;
                    string outDir = Path.Combine(_wormArchiveOptions.ArchiveDirectory, prefix.Replace('/', Path.DirectorySeparatorChar));
                    Directory.CreateDirectory(outDir);
                    string fileName = $"{template.TemplateId}_{now:yyyyMMddTHHmmssZ}.json";
                    string fullPath = Path.Combine(outDir, fileName);
                    string payload = AotJson.Serialize(template, JsonOptions);
                    await File.WriteAllTextAsync(fullPath, payload, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
                    status = ReportDeliveryStatuses.Sent;
                    artifactLocation = fullPath;
                    summary = $"Archived report JSON AST to '{fullPath}'.";
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Scheduled report archive export failed for '{ScheduleId}'.", schedule.ScheduleId);
                    status = ReportDeliveryStatuses.Failed;
                    summary = $"Archive export failed: {ex.Message}";
                }
            }
            else
            {
                status = ReportDeliveryStatuses.Skipped;
                summary = $"S3 target '{_wormArchiveOptions.S3?.BucketName}' requires background S3 archive worker for scheduled object upload.";
            }
        }

        var run = new ReportDeliveryRunDto
        {
            RunId = $"run-{Guid.NewGuid():N}"[..16],
            ScheduleId = schedule.ScheduleId,
            TemplateId = template.TemplateId,
            DeliveryChannel = schedule.DeliveryChannel,
            Status = status,
            Summary = summary,
            ArtifactLocation = artifactLocation,
            TriggeredBy = actor,
            ExecutedAtUtc = now
        };

        lock (_lock)
        {
            _deliveries.Insert(0, run);
            if (_deliveries.Count > MaxDeliveryRunsRetained)
            {
                _deliveries.RemoveRange(MaxDeliveryRunsRetained, _deliveries.Count - MaxDeliveryRunsRetained);
            }

            int idx = _schedules.FindIndex(s => string.Equals(s.ScheduleId, schedule.ScheduleId, StringComparison.Ordinal));
            if (idx >= 0)
            {
                var updatedSchedule = new ReportScheduleDto
                {
                    ScheduleId = schedule.ScheduleId,
                    TemplateId = schedule.TemplateId,
                    Name = schedule.Name,
                    Frequency = schedule.Frequency,
                    DayOfWeek = schedule.DayOfWeek,
                    DayOfMonth = schedule.DayOfMonth,
                    HourUtc = schedule.HourUtc,
                    MinuteUtc = schedule.MinuteUtc,
                    Enabled = schedule.Enabled,
                    DeliveryChannel = schedule.DeliveryChannel,
                    EmailRecipients = schedule.EmailRecipients,
                    S3Prefix = schedule.S3Prefix,
                    LastRunAtUtc = now,
                    NextRunAtUtc = schedule.NextRunAtUtc,
                    LastStatus = status,
                    CreatedBy = schedule.CreatedBy,
                    CreatedAtUtc = schedule.CreatedAtUtc,
                    UpdatedAtUtc = now
                };
                _schedules[idx] = updatedSchedule;
                PersistScheduleNoLock(updatedSchedule);
            }

            PersistDeliveryRunNoLock(run);
        }

        await AppendAuditAsync("REPORT.DELIVERY.EXECUTED", actor, $"Executed report schedule '{schedule.ScheduleId}' status={status}", cancellationToken).ConfigureAwait(false);
        return run;
    }

    public IReadOnlyList<ReportDeliveryRunDto> ListDeliveryRuns(int limit = 50)
    {
        int bounded = Math.Clamp(limit, 1, 200);
        lock (_lock)
        {
            return _deliveries.OrderByDescending(d => d.ExecutedAtUtc).Take(bounded).ToList();
        }
    }

    private void LoadAndSeed()
    {
        lock (_lock)
        {
            if (_store != null)
            {
                foreach (var rec in _store.LoadReportTemplates())
                {
                    TiptapDocumentAst? doc = null;
                    try
                    {
                        doc = AotJson.Deserialize<TiptapDocumentAst>(rec.DocumentJson, JsonOptions);
                    }
                    catch (JsonException)
                    {
                        doc = null;
                    }

                    if (doc != null)
                    {
                        _templates.Add(new ReportTemplateDto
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
                    _schedules.Add(new ReportScheduleDto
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
                    _deliveries.Add(new ReportDeliveryRunDto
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
                JsonFileStoreHelper.TryLoadList(_templatesPath, json => AotJson.Deserialize<List<ReportTemplateDto>>(json, JsonOptions), _templates, _logger);
                JsonFileStoreHelper.TryLoadList(_schedulesPath, json => AotJson.Deserialize<List<ReportScheduleDto>>(json, JsonOptions), _schedules, _logger);
                JsonFileStoreHelper.TryLoadList(_deliveriesPath, json => AotJson.Deserialize<List<ReportDeliveryRunDto>>(json, JsonOptions), _deliveries, _logger);
            }

            if (_templates.Count == 0)
            {
                DateTimeOffset now = _time.GetUtcNow();
                foreach (var seed in BuildBuiltInTemplates(now))
                {
                    _templates.Add(seed);
                    PersistTemplateNoLock(seed);
                }
            }
        }
    }

    private void PersistTemplateNoLock(ReportTemplateDto dto)
    {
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
            SaveTemplatesFileNoLock();
        }
    }

    private void PersistScheduleNoLock(ReportScheduleDto dto)
    {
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
            SaveSchedulesFileNoLock();
        }
    }

    private void PersistDeliveryRunNoLock(ReportDeliveryRunDto dto)
    {
        if (_store != null)
        {
            _store.AppendReportDeliveryRun(new ControlPlaneReportDeliveryRunRecord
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
            JsonFileStoreHelper.SaveAtomic(_deliveriesPath, _deliveries, list => AotJson.Serialize(list, JsonOptions));
        }
    }

    private void SaveTemplatesFileNoLock()
        => JsonFileStoreHelper.SaveAtomic(_templatesPath, _templates, list => AotJson.Serialize(list, JsonOptions));

    private void SaveSchedulesFileNoLock()
        => JsonFileStoreHelper.SaveAtomic(_schedulesPath, _schedules, list => AotJson.Serialize(list, JsonOptions));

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
            if (recipients.Count >= 20) break;
        }

        if (channel == ReportDeliveryChannels.Email && recipients.Count == 0)
        {
            throw new ArgumentException("At least one valid email recipient is required for email delivery.");
        }

        return recipients;
    }

    private static string? SanitizeS3Prefix(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "reports";
        string cleaned = raw.Trim().Trim('/');
        if (cleaned.Contains("..", StringComparison.Ordinal) || cleaned.Length > 200)
        {
            throw new ArgumentException("Invalid S3 prefix.");
        }
        return cleaned.Length == 0 ? "reports" : cleaned;
    }

    private static string NormalizeAudience(string? raw)
    {
        string trimmed = (raw ?? string.Empty).Trim().ToLowerInvariant();
        return ReportAudiences.All.Contains(trimmed, StringComparer.Ordinal) ? trimmed : ReportAudiences.Custom;
    }

    private static string NormalizeActor(string? actor)
        => string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();

    private static DateTimeOffset ComputeNextRunUtc(DateTimeOffset now, SaveReportScheduleRequest request)
    {
        int hour = Math.Clamp(request.HourUtc, 0, 23);
        int minute = Math.Clamp(request.MinuteUtc, 0, 59);
        var today = new DateTimeOffset(now.Year, now.Month, now.Day, hour, minute, 0, TimeSpan.Zero);
        return today > now ? today : today.AddDays(1);
    }

    private static string BuildPlainTextReportSummary(ReportTemplateDto template, PersonaReportResponse telemetry)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"TUM-OpenSIEM Report: {template.Name}");
        sb.AppendLine($"Generated UTC: {telemetry.GeneratedAtUtc:O} | Window: {telemetry.WindowDays} days");
        sb.AppendLine();
        sb.AppendLine(telemetry.Executive.Headline);
        sb.AppendLine();
        foreach (var kpi in telemetry.Executive.Kpis)
        {
            sb.AppendLine($"- {kpi.Label}: {kpi.Display} [{kpi.Status.ToUpperInvariant()}] — {kpi.Meaning}");
        }
        return sb.ToString();
    }

    private DispatchableAlertChannel? FindSmtpChannel()
    {
        if (_alertChannels is null) return null;
        return _alertChannels.GetEnabledDispatchChannels()
            .FirstOrDefault(c => string.Equals(c.Type, "email", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(c.SmtpHost));
    }

    private async Task AppendAuditAsync(string eventName, string actor, string message, CancellationToken cancellationToken)
    {
        if (_wormLedger is null) return;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            await _wormLedger.AppendEntryAsync(new TumLogEntry
            {
                EventName = eventName,
                StandardAction = eventName,
                Severity = "Info",
                Category = LogCategory.AuditTrail,
                UserId = actor,
                PayloadSanitized = message,
                TimestampUtc = _time.GetUtcNow()
            }, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to append WORM audit entry for {EventName}.", eventName);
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

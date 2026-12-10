// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Infrastructure.Serialization;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Durable security incident case management service with atomic JSON persistence.
/// </summary>
public sealed class IncidentManagementService : IIncidentManagementService
{
    private const string IncidentsFileName = "incidents.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    internal sealed class PersistedIncidentRecord
    {
        public string IncidentId { get; set; } = string.Empty;
        public string Title { get; set; } = string.Empty;
        public string Severity { get; set; } = "Medium";
        public string Status { get; set; } = "open";
        public string? Category { get; set; }
        public string Description { get; set; } = string.Empty;
        public string? AssignedTo { get; set; }
        public string CreatedBy { get; set; } = "system";
        public string? SourceIp { get; set; }
        public List<string> RelatedLogIds { get; set; } = new();
        public List<string> MitreTechniques { get; set; } = new();
        public List<IncidentNoteDto> Notes { get; set; } = new();
        public DateTimeOffset CreatedAtUtc { get; set; }
        public DateTimeOffset UpdatedAtUtc { get; set; }
    }

    private readonly string _incidentsFilePath;
    private readonly ILogger<IncidentManagementService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly object _lock = new();
    private readonly List<PersistedIncidentRecord> _incidents = new();
    private bool _storeLoaded;

    public IncidentManagementService(
        IOptions<SiemServerOptions> options,
        ILogger<IncidentManagementService> logger,
        TimeProvider? timeProvider = null,
        IControlPlaneStore? controlPlaneStore = null)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);

        _incidentsFilePath = Path.Combine(storageDir, IncidentsFileName);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _controlPlaneStore = controlPlaneStore;

        if (_controlPlaneStore == null)
        {
            LoadFromDiskNoLock();
        }
    }

    public IncidentListResponse ListIncidents(string? statusFilter = null)
    {
        string? normalizedFilter = null;
        if (!string.IsNullOrWhiteSpace(statusFilter))
        {
            if (!IncidentTaxonomy.TryNormalizeStatus(statusFilter, out string normalized))
            {
                throw new ArgumentException(
                    $"Unsupported incident status filter '{statusFilter}'. Allowed values: open, investigating, contained, resolved, false_positive.",
                    nameof(statusFilter));
            }
            normalizedFilter = normalized;
        }

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            int totalCount = _incidents.Count;
            int openCount = _incidents.Count(i => string.Equals(i.Status, "open", StringComparison.OrdinalIgnoreCase));
            int investigatingCount = _incidents.Count(i => string.Equals(i.Status, "investigating", StringComparison.OrdinalIgnoreCase));
            int containedCount = _incidents.Count(i => string.Equals(i.Status, "contained", StringComparison.OrdinalIgnoreCase));
            int resolvedCount = _incidents.Count(i => string.Equals(i.Status, "resolved", StringComparison.OrdinalIgnoreCase));

            IEnumerable<PersistedIncidentRecord> query = _incidents;
            if (normalizedFilter != null)
            {
                query = query.Where(i => string.Equals(i.Status, normalizedFilter, StringComparison.OrdinalIgnoreCase));
            }

            var items = query
                .OrderByDescending(i => i.UpdatedAtUtc)
                .Select(ToDto)
                .ToList();

            return new IncidentListResponse
            {
                TotalCount = totalCount,
                OpenCount = openCount,
                InvestigatingCount = investigatingCount,
                ContainedCount = containedCount,
                ResolvedCount = resolvedCount,
                Items = items
            };
        }
    }

    public SecurityIncidentDto CreateIncident(CreateIncidentRequest request, string createdBy)
    {
        ArgumentNullException.ThrowIfNull(request);

        string title = (request.Title ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(title))
        {
            throw new ArgumentException("Incident title is required.", nameof(request));
        }

        if (!IncidentTaxonomy.TryNormalizeSeverity(request.Severity, out string severity))
        {
            throw new ArgumentException(
                $"Unsupported incident severity '{request.Severity}'. Allowed values: Critical, High, Medium, Low.",
                nameof(request));
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        string incidentId = $"INC-{now.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture)}-{Guid.NewGuid().ToString("N")[..8].ToUpperInvariant()}";

        var record = new PersistedIncidentRecord
        {
            IncidentId = incidentId,
            Title = title,
            Severity = severity,
            Status = "open",
            Category = string.IsNullOrWhiteSpace(request.Category) ? null : request.Category.Trim(),
            Description = (request.Description ?? string.Empty).Trim(),
            AssignedTo = string.IsNullOrWhiteSpace(request.AssignedTo) ? null : request.AssignedTo.Trim(),
            CreatedBy = string.IsNullOrWhiteSpace(createdBy) ? "system" : createdBy.Trim(),
            SourceIp = string.IsNullOrWhiteSpace(request.SourceIp) ? null : request.SourceIp.Trim(),
            RelatedLogIds = NormalizeList(request.RelatedLogIds),
            MitreTechniques = NormalizeList(request.MitreTechniques),
            Notes = new List<IncidentNoteDto>(),
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertIncident(ToStoreRecord(record));
                _incidents.Add(record);
            }
            else
            {
                _incidents.Add(record);
                SaveToDiskAtomicNoLock();
            }
        }

        _logger.LogInformation("Created security incident '{IncidentId}' ({Severity}): {Title}",
            LogText.Sanitize(incidentId), LogText.Sanitize(severity), LogText.Sanitize(title));

        return ToDto(record);
    }

    public SecurityIncidentDto? UpdateIncident(string incidentId, UpdateIncidentRequest request, string actor)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return null;
        }

        ArgumentNullException.ThrowIfNull(request);

        string? normalizedStatus = null;
        if (request.Status != null)
        {
            if (!IncidentTaxonomy.TryNormalizeStatus(request.Status, out string status))
            {
                throw new ArgumentException(
                    $"Unsupported incident status '{request.Status}'. Allowed values: open, investigating, contained, resolved, false_positive.",
                    nameof(request));
            }
            normalizedStatus = status;
        }

        string? normalizedSeverity = null;
        if (request.Severity != null)
        {
            if (!IncidentTaxonomy.TryNormalizeSeverity(request.Severity, out string severity))
            {
                throw new ArgumentException(
                    $"Unsupported incident severity '{request.Severity}'. Allowed values: Critical, High, Medium, Low.",
                    nameof(request));
            }
            normalizedSeverity = severity;
        }

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = _incidents.FirstOrDefault(i =>
                string.Equals(i.IncidentId, incidentId.Trim(), StringComparison.OrdinalIgnoreCase));
            if (record == null)
            {
                return null;
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            string nextStatus = normalizedStatus ?? record.Status;
            string nextSeverity = normalizedSeverity ?? record.Severity;
            string? nextAssignedTo = request.AssignedTo != null
                ? (string.IsNullOrWhiteSpace(request.AssignedTo) ? null : request.AssignedTo.Trim())
                : record.AssignedTo;

            IncidentNoteDto? appendedNote = !string.IsNullOrWhiteSpace(request.AppendNote)
                ? new IncidentNoteDto
                {
                    NoteId = $"note-{Guid.NewGuid().ToString("N")[..10]}",
                    Author = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim(),
                    Content = request.AppendNote.Trim(),
                    CreatedAtUtc = now
                }
                : null;

            if (_controlPlaneStore != null)
            {
                var nextNotes = new List<IncidentNoteDto>(record.Notes);
                if (appendedNote != null)
                {
                    nextNotes.Add(appendedNote);
                }

                var candidate = new PersistedIncidentRecord
                {
                    IncidentId = record.IncidentId,
                    Title = record.Title,
                    Severity = nextSeverity,
                    Status = nextStatus,
                    Category = record.Category,
                    Description = record.Description,
                    AssignedTo = nextAssignedTo,
                    CreatedBy = record.CreatedBy,
                    SourceIp = record.SourceIp,
                    RelatedLogIds = record.RelatedLogIds,
                    MitreTechniques = record.MitreTechniques,
                    Notes = nextNotes,
                    CreatedAtUtc = record.CreatedAtUtc,
                    UpdatedAtUtc = now
                };
                _controlPlaneStore.UpsertIncident(ToStoreRecord(candidate));
            }

            record.Status = nextStatus;
            record.Severity = nextSeverity;
            record.AssignedTo = nextAssignedTo;
            if (appendedNote != null)
            {
                record.Notes.Add(appendedNote);
            }
            record.UpdatedAtUtc = now;

            if (_controlPlaneStore == null)
            {
                SaveToDiskAtomicNoLock();
            }

            _logger.LogInformation("Updated security incident '{IncidentId}' (status={Status}, severity={Severity}, assignee={Assignee})",
                LogText.Sanitize(record.IncidentId), LogText.Sanitize(record.Status), LogText.Sanitize(record.Severity), LogText.Sanitize(record.AssignedTo ?? "(unassigned)"));

            return ToDto(record);
        }
    }

    public bool DeleteIncident(string incidentId)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return false;
        }

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            string trimmedId = incidentId.Trim();
            var existing = _incidents.FirstOrDefault(i =>
                string.Equals(i.IncidentId, trimmedId, StringComparison.OrdinalIgnoreCase));
            if (existing == null)
            {
                return false;
            }

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.DeleteIncident(existing.IncidentId);
                _incidents.Remove(existing);
            }
            else
            {
                _incidents.Remove(existing);
                SaveToDiskAtomicNoLock();
            }

            _logger.LogInformation("Deleted security incident '{IncidentId}'.", existing.IncidentId);
            return true;
        }
    }

    private static List<string> NormalizeList(IReadOnlyList<string>? values)
    {
        if (values == null || values.Count == 0)
        {
            return new List<string>();
        }

        return values
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static SecurityIncidentDto ToDto(PersistedIncidentRecord record)
    {
        return new SecurityIncidentDto
        {
            IncidentId = record.IncidentId,
            Title = record.Title,
            Severity = record.Severity,
            Status = record.Status,
            Category = record.Category,
            Description = record.Description,
            AssignedTo = record.AssignedTo,
            CreatedBy = record.CreatedBy,
            SourceIp = record.SourceIp,
            RelatedLogIds = record.RelatedLogIds.ToList().AsReadOnly(),
            MitreTechniques = record.MitreTechniques.ToList().AsReadOnly(),
            Notes = record.Notes.ToList().AsReadOnly(),
            CreatedAtUtc = record.CreatedAtUtc,
            UpdatedAtUtc = record.UpdatedAtUtc
        };
    }

    private void EnsureStoreLoadedNoLock()
    {
        if (_controlPlaneStore == null || _storeLoaded)
        {
            return;
        }

        var loaded = _controlPlaneStore.LoadIncidents();
        _incidents.Clear();
        foreach (var item in loaded)
        {
            if (string.IsNullOrWhiteSpace(item.IncidentId))
            {
                continue;
            }

            _incidents.Add(new PersistedIncidentRecord
            {
                IncidentId = item.IncidentId.Trim(),
                Title = item.Title,
                Severity = item.Severity,
                Status = item.Status,
                Category = string.IsNullOrWhiteSpace(item.Category) ? null : item.Category.Trim(),
                Description = item.Description ?? string.Empty,
                AssignedTo = item.AssignedTo,
                CreatedBy = string.IsNullOrWhiteSpace(item.CreatedBy) ? "system" : item.CreatedBy,
                SourceIp = item.SourceIp,
                RelatedLogIds = item.RelatedLogIds?.ToList() ?? new List<string>(),
                MitreTechniques = item.MitreTechniques?.ToList() ?? new List<string>(),
                Notes = item.Notes?.ToList() ?? new List<IncidentNoteDto>(),
                CreatedAtUtc = item.CreatedAtUtc,
                UpdatedAtUtc = item.UpdatedAtUtc
            });
        }

        _storeLoaded = true;
    }

    private static ControlPlaneIncidentRecord ToStoreRecord(PersistedIncidentRecord record) => new()
    {
        IncidentId = record.IncidentId,
        Title = record.Title,
        Severity = record.Severity,
        Status = record.Status,
        Category = record.Category,
        Description = record.Description,
        AssignedTo = record.AssignedTo,
        CreatedBy = record.CreatedBy,
        SourceIp = record.SourceIp,
        RelatedLogIds = record.RelatedLogIds.ToList().AsReadOnly(),
        MitreTechniques = record.MitreTechniques.ToList().AsReadOnly(),
        Notes = record.Notes.ToList().AsReadOnly(),
        CreatedAtUtc = record.CreatedAtUtc,
        UpdatedAtUtc = record.UpdatedAtUtc
    };

    private void LoadFromDiskNoLock()
    {
        if (!File.Exists(_incidentsFilePath))
        {
            return;
        }

        try
        {
            string json = File.ReadAllText(_incidentsFilePath, Encoding.UTF8);
            var loaded = AotJson.Deserialize<List<PersistedIncidentRecord>>(json, JsonOptions);
            if (loaded != null)
            {
                _incidents.Clear();
                _incidents.AddRange(loaded.Where(i => !string.IsNullOrWhiteSpace(i.IncidentId)));
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load persisted security incidents from '{Path}'.", _incidentsFilePath);
        }
    }

    private void SaveToDiskAtomicNoLock()
    {
        string? dir = Path.GetDirectoryName(_incidentsFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_incidentsFilePath}.{Guid.NewGuid():N}.tmp";
        string json = AotJson.Serialize(_incidents, JsonOptions);
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, _incidentsFilePath, overwrite: true);
    }
}

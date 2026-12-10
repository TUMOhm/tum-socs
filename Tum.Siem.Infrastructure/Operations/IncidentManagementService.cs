// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Durable security incident case management service with atomic JSON / PostgreSQL persistence,
/// audited assignment (user or L1/L2/L3 tier), enforced lifecycle state machine, append-only
/// investigation notes, and server-UTC SLA tracking with one-time breach escalation.
/// </summary>
public sealed class IncidentManagementService : IIncidentManagementService
{
    private const string IncidentsFileName = "incidents.json";
    private const string SlaConfigFileName = "incident_sla_config.json";
    internal const string SlaConfigSettingKey = "incident.sla.config";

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
        public string Description { get; set; } = string.Empty;
        public string? AssignedTo { get; set; }
        public string? AssignedTier { get; set; }
        public string CreatedBy { get; set; } = "system";
        public string? SourceIp { get; set; }
        public string? ResolutionReasonCode { get; set; }
        public DateTimeOffset? AcknowledgedAtUtc { get; set; }
        public DateTimeOffset? ResolvedAtUtc { get; set; }
        public string? ResolvedBy { get; set; }
        public bool SlaBreachEscalated { get; set; }
        public DateTimeOffset? SlaBreachEscalatedAtUtc { get; set; }
        public List<string> RelatedLogIds { get; set; } = new();
        public List<string> MitreTechniques { get; set; } = new();
        public List<IncidentNoteDto> Notes { get; set; } = new();
        public List<IncidentAssignmentAuditDto> AssignmentHistory { get; set; } = new();
        public List<IncidentTransitionAuditDto> TransitionHistory { get; set; } = new();
        public DateTimeOffset CreatedAtUtc { get; set; }
        public DateTimeOffset UpdatedAtUtc { get; set; }
    }

    private readonly string _incidentsFilePath;
    private readonly string _slaConfigFilePath;
    private readonly ILogger<IncidentManagementService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly IAlertDispatcher? _alertDispatcher;
    private readonly ITamperProofLogStorage? _ledger;
    private readonly object _lock = new();
    private readonly List<PersistedIncidentRecord> _incidents = new();
    private readonly HashSet<string> _escalating = new(StringComparer.OrdinalIgnoreCase);
    private IncidentSlaConfigDto _slaConfig = IncidentSlaConfigDto.CreateDefault();
    private bool _storeLoaded;

    public IncidentManagementService(
        IOptions<SiemServerOptions> options,
        ILogger<IncidentManagementService> logger,
        TimeProvider? timeProvider = null,
        IControlPlaneStore? controlPlaneStore = null,
        IAlertDispatcher? alertDispatcher = null,
        ITamperProofLogStorage? ledger = null)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);

        _incidentsFilePath = Path.Combine(storageDir, IncidentsFileName);
        _slaConfigFilePath = Path.Combine(storageDir, SlaConfigFileName);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _controlPlaneStore = controlPlaneStore;
        _alertDispatcher = alertDispatcher;
        _ledger = ledger;

        if (_controlPlaneStore == null)
        {
            LoadFromDiskNoLock();
            LoadSlaConfigFromDiskNoLock();
        }
    }

    public IncidentListResponse ListIncidents(
        string? statusFilter = null,
        string? assigneeFilter = null,
        string? tierFilter = null,
        string? slaFilter = null)
    {
        string? normalizedStatus = null;
        if (!string.IsNullOrWhiteSpace(statusFilter))
        {
            if (!IncidentTaxonomy.TryNormalizeStatus(statusFilter, out string status))
            {
                throw new ArgumentException(
                    $"Unsupported incident status filter '{statusFilter}'. Allowed values: open (new), investigating, contained, resolved, false_positive.",
                    nameof(statusFilter));
            }
            normalizedStatus = status;
        }

        string? normalizedTier = null;
        bool filterUnassignedTier = false;
        if (!string.IsNullOrWhiteSpace(tierFilter))
        {
            string rawTier = tierFilter.Trim();
            if (string.Equals(rawTier, "unassigned", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(rawTier, "none", StringComparison.OrdinalIgnoreCase))
            {
                filterUnassignedTier = true;
            }
            else if (IncidentTiers.TryNormalize(rawTier, out string tier))
            {
                normalizedTier = tier;
            }
            else
            {
                throw new ArgumentException(
                    $"Unsupported tier filter '{tierFilter}'. Allowed values: L1, L2, L3, unassigned.",
                    nameof(tierFilter));
            }
        }

        string? normalizedSla = null;
        if (!string.IsNullOrWhiteSpace(slaFilter))
        {
            if (!IncidentSlaStatuses.TryNormalizeFilter(slaFilter, out string sla))
            {
                throw new ArgumentException(
                    $"Unsupported SLA filter '{slaFilter}'. Allowed values: ok, at_risk, breached.",
                    nameof(slaFilter));
            }
            normalizedSla = sla;
        }

        string? trimmedAssignee = string.IsNullOrWhiteSpace(assigneeFilter) ? null : assigneeFilter.Trim();

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            DateTimeOffset now = _timeProvider.GetUtcNow();
            var config = _slaConfig;

            var allDtos = _incidents
                .Select(r => ToDto(r, config, now))
                .ToList();

            int totalCount = allDtos.Count;
            int openCount = allDtos.Count(i => string.Equals(i.Status, "open", StringComparison.OrdinalIgnoreCase));
            int investigatingCount = allDtos.Count(i => string.Equals(i.Status, "investigating", StringComparison.OrdinalIgnoreCase));
            int containedCount = allDtos.Count(i => string.Equals(i.Status, "contained", StringComparison.OrdinalIgnoreCase));
            int resolvedCount = allDtos.Count(i => string.Equals(i.Status, "resolved", StringComparison.OrdinalIgnoreCase));
            int falsePositiveCount = allDtos.Count(i => string.Equals(i.Status, "false_positive", StringComparison.OrdinalIgnoreCase));
            int slaOkCount = allDtos.Count(i => string.Equals(i.Sla?.Status, IncidentSlaStatuses.Ok, StringComparison.OrdinalIgnoreCase));
            int slaAtRiskCount = allDtos.Count(i => string.Equals(i.Sla?.Status, IncidentSlaStatuses.AtRisk, StringComparison.OrdinalIgnoreCase));
            int slaBreachedCount = allDtos.Count(i => string.Equals(i.Sla?.Status, IncidentSlaStatuses.Breached, StringComparison.OrdinalIgnoreCase));

            IEnumerable<SecurityIncidentDto> query = allDtos;
            if (normalizedStatus != null)
            {
                query = query.Where(i => string.Equals(i.Status, normalizedStatus, StringComparison.OrdinalIgnoreCase));
            }

            if (trimmedAssignee != null)
            {
                if (string.Equals(trimmedAssignee, "unassigned", StringComparison.OrdinalIgnoreCase))
                {
                    query = query.Where(i => string.IsNullOrWhiteSpace(i.AssignedTo));
                }
                else
                {
                    query = query.Where(i => string.Equals(i.AssignedTo, trimmedAssignee, StringComparison.OrdinalIgnoreCase));
                }
            }

            if (filterUnassignedTier)
            {
                query = query.Where(i => string.IsNullOrWhiteSpace(i.AssignedTier));
            }
            else if (normalizedTier != null)
            {
                query = query.Where(i => string.Equals(i.AssignedTier, normalizedTier, StringComparison.OrdinalIgnoreCase));
            }

            if (normalizedSla != null)
            {
                query = query.Where(i => string.Equals(i.Sla?.Status, normalizedSla, StringComparison.OrdinalIgnoreCase));
            }

            var items = query
                .OrderByDescending(i => i.UpdatedAtUtc)
                .ToList();

            return new IncidentListResponse
            {
                TotalCount = totalCount,
                OpenCount = openCount,
                InvestigatingCount = investigatingCount,
                ContainedCount = containedCount,
                ResolvedCount = resolvedCount,
                FalsePositiveCount = falsePositiveCount,
                SlaOkCount = slaOkCount,
                SlaAtRiskCount = slaAtRiskCount,
                SlaBreachedCount = slaBreachedCount,
                ResolutionReasonCodes = config.ResolutionReasonCodes.ToList().AsReadOnly(),
                Items = items
            };
        }
    }

    public SecurityIncidentDto? GetIncident(string incidentId)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return null;
        }

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = FindIncidentNoLock(incidentId);
            return record == null ? null : ToDto(record, _slaConfig, _timeProvider.GetUtcNow());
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

        if (title.Length > IncidentWorkflowRules.MaxTitleLength)
        {
            throw new ArgumentException($"Incident title cannot exceed {IncidentWorkflowRules.MaxTitleLength} characters.", nameof(request));
        }

        string description = (request.Description ?? string.Empty).Trim();
        if (description.Length > IncidentWorkflowRules.MaxDescriptionLength)
        {
            throw new ArgumentException($"Incident description cannot exceed {IncidentWorkflowRules.MaxDescriptionLength} characters.", nameof(request));
        }

        if (!IncidentTaxonomy.TryNormalizeSeverity(request.Severity, out string severity))
        {
            throw new ArgumentException(
                $"Unsupported incident severity '{request.Severity}'. Allowed values: Critical, High, Medium, Low.",
                nameof(request));
        }

        string? assignedTo = NormalizeOptionalBounded(request.AssignedTo, IncidentWorkflowRules.MaxAssigneeLength, "AssignedTo");
        string? assignedTier = null;
        if (!string.IsNullOrWhiteSpace(request.AssignedTier))
        {
            if (!IncidentTiers.TryNormalize(request.AssignedTier, out string normalizedTier))
            {
                throw new ArgumentException(
                    $"Unsupported assignment tier '{request.AssignedTier}'. Allowed values: L1, L2, L3.",
                    nameof(request));
            }
            assignedTier = normalizedTier;
        }

        string actor = string.IsNullOrWhiteSpace(createdBy) ? "system" : createdBy.Trim();
        DateTimeOffset now = _timeProvider.GetUtcNow();
        string incidentId = $"INC-{now.ToString("yyyyMMdd", CultureInfo.InvariantCulture)}-{Guid.NewGuid().ToString("N")[..8].ToUpperInvariant()}";

        var assignmentHistory = new List<IncidentAssignmentAuditDto>();
        if (assignedTo != null || assignedTier != null)
        {
            assignmentHistory.Add(new IncidentAssignmentAuditDto
            {
                AuditId = $"asg-{Guid.NewGuid().ToString("N")[..10]}",
                Actor = actor,
                ChangedAtUtc = now,
                FromAssignee = null,
                ToAssignee = assignedTo,
                FromTier = null,
                ToTier = assignedTier,
                Reason = "Initial assignment on case creation"
            });
        }

        var record = new PersistedIncidentRecord
        {
            IncidentId = incidentId,
            Title = title,
            Severity = severity,
            Status = "open",
            Description = description,
            AssignedTo = assignedTo,
            AssignedTier = assignedTier,
            CreatedBy = actor,
            SourceIp = NormalizeOptionalBounded(request.SourceIp, 64, "SourceIp"),
            RelatedLogIds = NormalizeList(request.RelatedLogIds),
            MitreTechniques = NormalizeList(request.MitreTechniques),
            Notes = new List<IncidentNoteDto>(),
            AssignmentHistory = assignmentHistory,
            TransitionHistory = new List<IncidentTransitionAuditDto>(),
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };

        SecurityIncidentDto dto;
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
                var nextList = new List<PersistedIncidentRecord>(_incidents) { record };
                SaveToDiskAtomicNoLock(nextList);
                _incidents.Add(record);
            }

            dto = ToDto(record, _slaConfig, now);
        }

        _logger.LogInformation("Created security incident '{IncidentId}' ({Severity}): {Title}",
            LogText.Sanitize(incidentId), LogText.Sanitize(severity), LogText.Sanitize(title));

        return dto;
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
                    $"Unsupported incident status '{request.Status}'. Allowed values: open (new), investigating, resolved, false_positive.",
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

        string? normalizedTier = null;
        bool tierSpecified = request.AssignedTier != null;
        if (tierSpecified && !string.IsNullOrWhiteSpace(request.AssignedTier))
        {
            if (!IncidentTiers.TryNormalize(request.AssignedTier, out string tier))
            {
                throw new ArgumentException(
                    $"Unsupported assignment tier '{request.AssignedTier}'. Allowed values: L1, L2, L3.",
                    nameof(request));
            }
            normalizedTier = tier;
        }

        string? nextAssignedToInput = request.AssignedTo != null
            ? NormalizeOptionalBounded(request.AssignedTo, IncidentWorkflowRules.MaxAssigneeLength, "AssignedTo")
            : null;
        string? assignmentReason = NormalizeOptionalBounded(request.AssignmentReason, IncidentWorkflowRules.MaxReasonNoteLength, "AssignmentReason");
        string? appendNoteContent = ValidateOptionalNote(request.AppendNote);
        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();

        SecurityIncidentDto dto;
        IncidentAssignmentAuditDto? assignmentAudit = null;
        IncidentTransitionAuditDto? transitionAudit = null;

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = FindIncidentNoLock(incidentId);
            if (record == null)
            {
                return null;
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            string nextStatus = normalizedStatus ?? record.Status;
            string nextSeverity = normalizedSeverity ?? record.Severity;
            string? nextAssignedTo = request.AssignedTo != null ? nextAssignedToInput : record.AssignedTo;
            string? nextAssignedTier = tierSpecified ? normalizedTier : record.AssignedTier;
            string? nextResolutionReason = record.ResolutionReasonCode;
            DateTimeOffset? nextAckUtc = record.AcknowledgedAtUtc;
            DateTimeOffset? nextResolvedUtc = record.ResolvedAtUtc;
            string? nextResolvedBy = record.ResolvedBy;

            bool statusChanged = !string.Equals(nextStatus, record.Status, StringComparison.OrdinalIgnoreCase);
            if (statusChanged)
            {
                ValidateTransitionNoLock(record.Status, nextStatus, request.ResolutionReasonCode, out string? canonicalReason);
                ApplyTransitionMetadata(
                    record.Status,
                    nextStatus,
                    canonicalReason,
                    safeActor,
                    now,
                    ref nextResolutionReason,
                    ref nextAckUtc,
                    ref nextResolvedUtc,
                    ref nextResolvedBy);

                transitionAudit = new IncidentTransitionAuditDto
                {
                    TransitionId = $"trn-{Guid.NewGuid().ToString("N")[..10]}",
                    Actor = safeActor,
                    ChangedAtUtc = now,
                    FromStatus = record.Status,
                    ToStatus = nextStatus,
                    ResolutionReasonCode = canonicalReason,
                    Note = appendNoteContent
                };
            }

            bool assignmentChanged =
                !string.Equals(record.AssignedTo, nextAssignedTo, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(record.AssignedTier, nextAssignedTier, StringComparison.OrdinalIgnoreCase);
            if (assignmentChanged)
            {
                assignmentAudit = new IncidentAssignmentAuditDto
                {
                    AuditId = $"asg-{Guid.NewGuid().ToString("N")[..10]}",
                    Actor = safeActor,
                    ChangedAtUtc = now,
                    FromAssignee = record.AssignedTo,
                    ToAssignee = nextAssignedTo,
                    FromTier = record.AssignedTier,
                    ToTier = nextAssignedTier,
                    Reason = assignmentReason
                };
            }

            IncidentNoteDto? appendedNote = null;
            if (appendNoteContent != null)
            {
                EnsureNoteCapacity(record);
                appendedNote = new IncidentNoteDto
                {
                    NoteId = $"note-{Guid.NewGuid().ToString("N")[..10]}",
                    Author = safeActor,
                    Content = appendNoteContent,
                    CreatedAtUtc = now
                };
            }

            var candidate = CloneRecord(record);
            candidate.Status = nextStatus;
            candidate.Severity = nextSeverity;
            candidate.AssignedTo = nextAssignedTo;
            candidate.AssignedTier = nextAssignedTier;
            candidate.ResolutionReasonCode = nextResolutionReason;
            candidate.AcknowledgedAtUtc = nextAckUtc;
            candidate.ResolvedAtUtc = nextResolvedUtc;
            candidate.ResolvedBy = nextResolvedBy;
            candidate.UpdatedAtUtc = now;
            if (appendedNote != null)
            {
                candidate.Notes.Add(appendedNote);
            }
            if (assignmentAudit != null)
            {
                candidate.AssignmentHistory.Add(assignmentAudit);
            }
            if (transitionAudit != null)
            {
                candidate.TransitionHistory.Add(transitionAudit);
            }

            PersistReplacementNoLock(record, candidate);
            dto = ToDto(candidate, _slaConfig, now);
        }

        if (assignmentAudit != null)
        {
            AuditWorkflowEvent("INCIDENT.ASSIGNED", safeActor,
                $"incident={LogText.Sanitize(dto.IncidentId)} fromAssignee={LogText.Sanitize(assignmentAudit.FromAssignee ?? "(unassigned)")} toAssignee={LogText.Sanitize(assignmentAudit.ToAssignee ?? "(unassigned)")} fromTier={LogText.Sanitize(assignmentAudit.FromTier ?? "(none)")} toTier={LogText.Sanitize(assignmentAudit.ToTier ?? "(none)")}");
        }

        if (transitionAudit != null)
        {
            AuditWorkflowEvent("INCIDENT.TRANSITIONED", safeActor,
                $"incident={LogText.Sanitize(dto.IncidentId)} from={transitionAudit.FromStatus} to={transitionAudit.ToStatus} reason={LogText.Sanitize(transitionAudit.ResolutionReasonCode ?? "(none)")}");
        }

        _logger.LogInformation("Updated security incident '{IncidentId}' (status={Status}, severity={Severity}, assignee={Assignee}, tier={Tier})",
            LogText.Sanitize(dto.IncidentId), LogText.Sanitize(dto.Status), LogText.Sanitize(dto.Severity),
            LogText.Sanitize(dto.AssignedTo ?? "(unassigned)"), LogText.Sanitize(dto.AssignedTier ?? "(none)"));

        return dto;
    }

    public SecurityIncidentDto? AssignIncident(string incidentId, AssignIncidentRequest request, string actor)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return null;
        }

        ArgumentNullException.ThrowIfNull(request);

        bool assigneeRequested = request.ClearAssignee || request.AssignedTo != null;
        bool tierRequested = request.ClearTier || request.AssignedTier != null;
        if (!assigneeRequested && !tierRequested)
        {
            throw new ArgumentException("At least one assignment target (assignedTo, assignedTier, clearAssignee, or clearTier) is required.", nameof(request));
        }

        string? nextAssigneeInput = request.ClearAssignee
            ? null
            : NormalizeOptionalBounded(request.AssignedTo, IncidentWorkflowRules.MaxAssigneeLength, "AssignedTo");

        string? nextTierInput = null;
        if (!request.ClearTier && !string.IsNullOrWhiteSpace(request.AssignedTier))
        {
            if (!IncidentTiers.TryNormalize(request.AssignedTier, out string normalizedTier))
            {
                throw new ArgumentException(
                    $"Unsupported assignment tier '{request.AssignedTier}'. Allowed values: L1, L2, L3.",
                    nameof(request));
            }
            nextTierInput = normalizedTier;
        }

        string? reason = NormalizeOptionalBounded(request.Reason, IncidentWorkflowRules.MaxReasonNoteLength, "Reason");
        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();

        SecurityIncidentDto dto;
        IncidentAssignmentAuditDto? auditEntry = null;

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = FindIncidentNoLock(incidentId);
            if (record == null)
            {
                return null;
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            string? nextAssignee = assigneeRequested ? nextAssigneeInput : record.AssignedTo;
            string? nextTier = tierRequested ? nextTierInput : record.AssignedTier;

            bool changed =
                !string.Equals(record.AssignedTo, nextAssignee, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(record.AssignedTier, nextTier, StringComparison.OrdinalIgnoreCase);

            if (!changed)
            {
                return ToDto(record, _slaConfig, now);
            }

            auditEntry = new IncidentAssignmentAuditDto
            {
                AuditId = $"asg-{Guid.NewGuid().ToString("N")[..10]}",
                Actor = safeActor,
                ChangedAtUtc = now,
                FromAssignee = record.AssignedTo,
                ToAssignee = nextAssignee,
                FromTier = record.AssignedTier,
                ToTier = nextTier,
                Reason = reason
            };

            var candidate = CloneRecord(record);
            candidate.AssignedTo = nextAssignee;
            candidate.AssignedTier = nextTier;
            candidate.UpdatedAtUtc = now;
            candidate.AssignmentHistory.Add(auditEntry);

            PersistReplacementNoLock(record, candidate);
            dto = ToDto(candidate, _slaConfig, now);
        }

        AuditWorkflowEvent("INCIDENT.ASSIGNED", safeActor,
            $"incident={LogText.Sanitize(dto.IncidentId)} fromAssignee={LogText.Sanitize(auditEntry.FromAssignee ?? "(unassigned)")} toAssignee={LogText.Sanitize(auditEntry.ToAssignee ?? "(unassigned)")} fromTier={LogText.Sanitize(auditEntry.FromTier ?? "(none)")} toTier={LogText.Sanitize(auditEntry.ToTier ?? "(none)")}");

        _logger.LogInformation("Assigned security incident '{IncidentId}' by '{Actor}': assignee '{FromAssignee}'->'{ToAssignee}', tier '{FromTier}'->'{ToTier}'",
            LogText.Sanitize(dto.IncidentId), LogText.Sanitize(safeActor),
            LogText.Sanitize(auditEntry.FromAssignee ?? "(unassigned)"), LogText.Sanitize(auditEntry.ToAssignee ?? "(unassigned)"),
            LogText.Sanitize(auditEntry.FromTier ?? "(none)"), LogText.Sanitize(auditEntry.ToTier ?? "(none)"));

        return dto;
    }

    public SecurityIncidentDto? TransitionIncident(string incidentId, TransitionIncidentRequest request, string actor)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return null;
        }

        ArgumentNullException.ThrowIfNull(request);

        if (!IncidentTaxonomy.TryNormalizeStatus(request.TargetStatus, out string targetStatus))
        {
            throw new ArgumentException(
                $"Unsupported target status '{request.TargetStatus}'. Allowed lifecycle states: open (new), investigating, resolved, false_positive.",
                nameof(request));
        }

        string? noteContent = ValidateOptionalNote(request.Note);
        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();

        SecurityIncidentDto dto;
        IncidentTransitionAuditDto transitionAudit;

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = FindIncidentNoLock(incidentId);
            if (record == null)
            {
                return null;
            }

            ValidateTransitionNoLock(record.Status, targetStatus, request.ResolutionReasonCode, out string? canonicalReason);

            DateTimeOffset now = _timeProvider.GetUtcNow();
            string? nextResolutionReason = record.ResolutionReasonCode;
            DateTimeOffset? nextAckUtc = record.AcknowledgedAtUtc;
            DateTimeOffset? nextResolvedUtc = record.ResolvedAtUtc;
            string? nextResolvedBy = record.ResolvedBy;

            ApplyTransitionMetadata(
                record.Status,
                targetStatus,
                canonicalReason,
                safeActor,
                now,
                ref nextResolutionReason,
                ref nextAckUtc,
                ref nextResolvedUtc,
                ref nextResolvedBy);

            IncidentNoteDto? appendedNote = null;
            if (noteContent != null)
            {
                EnsureNoteCapacity(record);
                appendedNote = new IncidentNoteDto
                {
                    NoteId = $"note-{Guid.NewGuid().ToString("N")[..10]}",
                    Author = safeActor,
                    Content = noteContent,
                    CreatedAtUtc = now
                };
            }

            transitionAudit = new IncidentTransitionAuditDto
            {
                TransitionId = $"trn-{Guid.NewGuid().ToString("N")[..10]}",
                Actor = safeActor,
                ChangedAtUtc = now,
                FromStatus = record.Status,
                ToStatus = targetStatus,
                ResolutionReasonCode = canonicalReason,
                Note = noteContent
            };

            var candidate = CloneRecord(record);
            candidate.Status = targetStatus;
            candidate.ResolutionReasonCode = nextResolutionReason;
            candidate.AcknowledgedAtUtc = nextAckUtc;
            candidate.ResolvedAtUtc = nextResolvedUtc;
            candidate.ResolvedBy = nextResolvedBy;
            candidate.UpdatedAtUtc = now;
            if (appendedNote != null)
            {
                candidate.Notes.Add(appendedNote);
            }
            candidate.TransitionHistory.Add(transitionAudit);

            PersistReplacementNoLock(record, candidate);
            dto = ToDto(candidate, _slaConfig, now);
        }

        AuditWorkflowEvent("INCIDENT.TRANSITIONED", safeActor,
            $"incident={LogText.Sanitize(dto.IncidentId)} from={transitionAudit.FromStatus} to={transitionAudit.ToStatus} reason={LogText.Sanitize(transitionAudit.ResolutionReasonCode ?? "(none)")}");

        _logger.LogInformation("Transitioned security incident '{IncidentId}' from '{FromStatus}' to '{ToStatus}' by '{Actor}' (reason={Reason})",
            LogText.Sanitize(dto.IncidentId), LogText.Sanitize(transitionAudit.FromStatus),
            LogText.Sanitize(transitionAudit.ToStatus), LogText.Sanitize(safeActor),
            LogText.Sanitize(transitionAudit.ResolutionReasonCode ?? "(none)"));

        return dto;
    }

    public SecurityIncidentDto? AddNote(string incidentId, AddIncidentNoteRequest request, string actor)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return null;
        }

        ArgumentNullException.ThrowIfNull(request);

        string content = (request.Content ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(content))
        {
            throw new ArgumentException("Note content is required.", nameof(request));
        }

        if (content.Length > IncidentWorkflowRules.MaxNoteLength)
        {
            throw new ArgumentException($"Note content cannot exceed {IncidentWorkflowRules.MaxNoteLength} characters.", nameof(request));
        }

        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = FindIncidentNoLock(incidentId);
            if (record == null)
            {
                return null;
            }

            EnsureNoteCapacity(record);
            DateTimeOffset now = _timeProvider.GetUtcNow();
            var note = new IncidentNoteDto
            {
                NoteId = $"note-{Guid.NewGuid().ToString("N")[..10]}",
                Author = safeActor,
                Content = content,
                CreatedAtUtc = now
            };

            var candidate = CloneRecord(record);
            candidate.Notes.Add(note);
            candidate.UpdatedAtUtc = now;

            PersistReplacementNoLock(record, candidate);
            return ToDto(candidate, _slaConfig, now);
        }
    }

    public IncidentSlaConfigDto GetSlaConfig()
    {
        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            return _slaConfig.DeepCopy();
        }
    }

    public IncidentSlaConfigDto UpdateSlaConfig(UpdateIncidentSlaConfigRequest request, string actor)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (request.AtRiskThresholdPercent is < IncidentWorkflowRules.MinAtRiskThresholdPercent or > IncidentWorkflowRules.MaxAtRiskThresholdPercent)
        {
            throw new ArgumentException(
                $"AtRiskThresholdPercent must be between {IncidentWorkflowRules.MinAtRiskThresholdPercent} and {IncidentWorkflowRules.MaxAtRiskThresholdPercent}.",
                nameof(request));
        }

        if (request.Targets == null || request.Targets.Count == 0)
        {
            throw new ArgumentException("SLA targets for Critical, High, Medium, and Low severities are required.", nameof(request));
        }

        var normalizedTargets = new Dictionary<string, IncidentSlaTargetDto>(StringComparer.OrdinalIgnoreCase);
        foreach (string severity in IncidentTaxonomy.CanonicalSeverities.Values)
        {
            var match = request.Targets.FirstOrDefault(kvp => string.Equals(kvp.Key?.Trim(), severity, StringComparison.OrdinalIgnoreCase));
            if (match.Value == null)
            {
                throw new ArgumentException($"SLA target for severity '{severity}' is required.", nameof(request));
            }

            if (match.Value.ResponseMinutes is < IncidentWorkflowRules.MinResponseMinutes or > IncidentWorkflowRules.MaxResponseMinutes)
            {
                throw new ArgumentException(
                    $"ResponseMinutes for '{severity}' must be between {IncidentWorkflowRules.MinResponseMinutes} and {IncidentWorkflowRules.MaxResponseMinutes}.",
                    nameof(request));
            }

            if (match.Value.ResolutionMinutes is < IncidentWorkflowRules.MinResolutionMinutes or > IncidentWorkflowRules.MaxResolutionMinutes)
            {
                throw new ArgumentException(
                    $"ResolutionMinutes for '{severity}' must be between {IncidentWorkflowRules.MinResolutionMinutes} and {IncidentWorkflowRules.MaxResolutionMinutes}.",
                    nameof(request));
            }

            if (match.Value.ResolutionMinutes < match.Value.ResponseMinutes)
            {
                throw new ArgumentException(
                    $"ResolutionMinutes for '{severity}' ({match.Value.ResolutionMinutes}) cannot be less than ResponseMinutes ({match.Value.ResponseMinutes}).",
                    nameof(request));
            }

            normalizedTargets[severity] = new IncidentSlaTargetDto
            {
                ResponseMinutes = match.Value.ResponseMinutes,
                ResolutionMinutes = match.Value.ResolutionMinutes
            };
        }

        List<string>? normalizedReasons = null;
        if (request.ResolutionReasonCodes != null)
        {
            if (request.ResolutionReasonCodes.Count == 0 || request.ResolutionReasonCodes.Count > IncidentWorkflowRules.MaxResolutionReasonCodes)
            {
                throw new ArgumentException(
                    $"ResolutionReasonCodes must contain between 1 and {IncidentWorkflowRules.MaxResolutionReasonCodes} entries.",
                    nameof(request));
            }

            normalizedReasons = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string rawCode in request.ResolutionReasonCodes)
            {
                if (!IncidentWorkflowRules.IsValidReasonCodeFormat(rawCode))
                {
                    throw new ArgumentException(
                        $"Invalid resolution reason code '{rawCode}'. Codes must be 2-64 lowercase letters, digits, underscores, or hyphens.",
                        nameof(request));
                }

                string canonical = rawCode.Trim().ToLowerInvariant();
                if (seen.Add(canonical))
                {
                    normalizedReasons.Add(canonical);
                }
            }
        }

        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();
        DateTimeOffset now = _timeProvider.GetUtcNow();

        IncidentSlaConfigDto updated;
        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            updated = new IncidentSlaConfigDto
            {
                AtRiskThresholdPercent = request.AtRiskThresholdPercent,
                Targets = normalizedTargets,
                ResolutionReasonCodes = normalizedReasons ?? [.. _slaConfig.ResolutionReasonCodes],
                UpdatedBy = safeActor,
                UpdatedAtUtc = now
            };

            if (_controlPlaneStore != null)
            {
                string json = AotJson.Serialize(updated, JsonOptions);
                _controlPlaneStore.UpsertSettingJson(SlaConfigSettingKey, json, safeActor, now);
            }
            else
            {
                SaveSlaConfigToDiskAtomicNoLock(updated);
            }

            _slaConfig = updated;
        }

        AuditWorkflowEvent("INCIDENT.SLA_CONFIG_UPDATED", safeActor,
            $"atRisk={updated.AtRiskThresholdPercent}% reasons={updated.ResolutionReasonCodes.Count}");

        _logger.LogInformation("Updated incident SLA configuration by '{Actor}' (atRisk={AtRisk}%).",
            LogText.Sanitize(safeActor), updated.AtRiskThresholdPercent);

        return updated.DeepCopy();
    }

    public async Task<int> EvaluateSlaBreachesAsync(CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        var candidates = new List<(string IncidentId, string Title, string Severity, string? AssignedTo, string? AssignedTier, string? SourceIp, IncidentSlaDto Sla)>();

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            foreach (var record in _incidents)
            {
                if (record.SlaBreachEscalated || _escalating.Contains(record.IncidentId))
                {
                    continue;
                }

                if (IncidentWorkflowRules.IsClosingStatus(record.Status))
                {
                    continue;
                }

                var sla = IncidentSlaCalculator.Evaluate(
                    record.Severity,
                    record.Status,
                    record.CreatedAtUtc,
                    record.AcknowledgedAtUtc,
                    record.ResolvedAtUtc,
                    record.SlaBreachEscalated,
                    record.SlaBreachEscalatedAtUtc,
                    _slaConfig,
                    now);

                if (string.Equals(sla.Status, IncidentSlaStatuses.Breached, StringComparison.Ordinal))
                {
                    _escalating.Add(record.IncidentId);
                    candidates.Add((record.IncidentId, record.Title, record.Severity, record.AssignedTo, record.AssignedTier, record.SourceIp, sla));
                }
            }
        }

        int escalatedCount = 0;
        foreach (var item in candidates)
        {
            try
            {
                string breachKinds = item.Sla.ResponseBreached && item.Sla.ResolutionBreached
                    ? "response & resolution"
                    : item.Sla.ResponseBreached ? "response" : "resolution";

                _logger.LogWarning(
                    "Incident SLA breached ({BreachKinds}): '{IncidentId}' ({Severity}) assignee={Assignee} tier={Tier} responseDue={ResponseDue:O} resolutionDue={ResolutionDue:O}",
                    breachKinds,
                    LogText.Sanitize(item.IncidentId),
                    LogText.Sanitize(item.Severity),
                    LogText.Sanitize(item.AssignedTo ?? "(unassigned)"),
                    LogText.Sanitize(item.AssignedTier ?? "(none)"),
                    item.Sla.ResponseDueUtc,
                    item.Sla.ResolutionDueUtc);

                AuditWorkflowEvent(
                    "INCIDENT.SLA_BREACHED",
                    "sla-monitor",
                    $"incident={LogText.Sanitize(item.IncidentId)} severity={item.Severity} breach={breachKinds} responseDue={item.Sla.ResponseDueUtc:O} resolutionDue={item.Sla.ResolutionDueUtc:O}");

                if (_alertDispatcher != null)
                {
                    try
                    {
                        await _alertDispatcher.DispatchAlertAsync(new AlertNotification
                        {
                            Title = $"Incident SLA breached ({breachKinds}): {item.IncidentId}",
                            Description = $"Incident '{LogText.Sanitize(item.Title)}' ({item.Severity}) breached its {breachKinds} SLA target (response due {item.Sla.ResponseDueUtc:u}, resolution due {item.Sla.ResolutionDueUtc:u}).",
                            SeverityBand = MapSeverityToBand(item.Severity),
                            RiskScore = MapSeverityToRiskScore(item.Severity),
                            TimestampUtc = now,
                            ClientIp = item.SourceIp ?? "0.0.0.0",
                            ApplicationName = "TUM-SIEM-INCIDENTS",
                            StandardAction = $"INCIDENT_SLA_BREACH:{item.IncidentId}"
                        }, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        _logger.LogWarning(ex, "Alert dispatch for SLA breach on incident '{IncidentId}' failed; breach flag still persisted.", LogText.Sanitize(item.IncidentId));
                    }
                }

                lock (_lock)
                {
                    var current = FindIncidentNoLock(item.IncidentId);
                    if (current != null && !current.SlaBreachEscalated)
                    {
                        var updated = CloneRecord(current);
                        updated.SlaBreachEscalated = true;
                        updated.SlaBreachEscalatedAtUtc = now;
                        updated.UpdatedAtUtc = now;
                        PersistReplacementNoLock(current, updated);
                        escalatedCount++;
                    }
                }
            }
            finally
            {
                lock (_lock)
                {
                    _escalating.Remove(item.IncidentId);
                }
            }
        }

        return escalatedCount;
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
            var existing = FindIncidentNoLock(incidentId);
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
                var nextList = _incidents.Where(i => !ReferenceEquals(i, existing)).ToList();
                SaveToDiskAtomicNoLock(nextList);
                _incidents.Remove(existing);
            }

            _logger.LogInformation("Deleted security incident '{IncidentId}'.", LogText.Sanitize(existing.IncidentId));
            return true;
        }
    }

    private void ValidateTransitionNoLock(
        string fromStatus,
        string toStatus,
        string? resolutionReasonCode,
        out string? canonicalReasonCode)
    {
        canonicalReasonCode = null;
        if (!IncidentWorkflowRules.CanTransition(fromStatus, toStatus))
        {
            var allowed = IncidentWorkflowRules.GetAllowedTransitions(fromStatus);
            string allowedText = allowed.Count == 0 ? "none" : string.Join(", ", allowed);
            throw new InvalidOperationException(
                $"Invalid lifecycle transition from '{fromStatus}' to '{toStatus}'. Allowed transitions from '{fromStatus}': {allowedText}.");
        }

        if (IncidentWorkflowRules.IsClosingStatus(toStatus))
        {
            if (string.IsNullOrWhiteSpace(resolutionReasonCode))
            {
                throw new ArgumentException(
                    $"Closing an incident as '{toStatus}' requires a resolutionReasonCode. Allowed values: {string.Join(", ", _slaConfig.ResolutionReasonCodes)}.");
            }

            string trimmed = resolutionReasonCode.Trim();
            string? match = _slaConfig.ResolutionReasonCodes.FirstOrDefault(
                c => string.Equals(c, trimmed, StringComparison.OrdinalIgnoreCase));
            if (match == null)
            {
                throw new ArgumentException(
                    $"Unsupported resolution reason code '{resolutionReasonCode}'. Allowed values: {string.Join(", ", _slaConfig.ResolutionReasonCodes)}.");
            }

            canonicalReasonCode = match;
        }
    }

    private static void ApplyTransitionMetadata(
        string fromStatus,
        string toStatus,
        string? canonicalReasonCode,
        string actor,
        DateTimeOffset now,
        ref string? resolutionReasonCode,
        ref DateTimeOffset? acknowledgedAtUtc,
        ref DateTimeOffset? resolvedAtUtc,
        ref string? resolvedBy)
    {
        if (string.Equals(toStatus, "investigating", StringComparison.OrdinalIgnoreCase))
        {
            acknowledgedAtUtc ??= now;
            if (IncidentWorkflowRules.IsClosingStatus(fromStatus))
            {
                resolutionReasonCode = null;
                resolvedAtUtc = null;
                resolvedBy = null;
            }
        }
        else if (IncidentWorkflowRules.IsClosingStatus(toStatus))
        {
            acknowledgedAtUtc ??= now;
            resolutionReasonCode = canonicalReasonCode;
            resolvedAtUtc = now;
            resolvedBy = actor;
        }
    }

    private static void EnsureNoteCapacity(PersistedIncidentRecord record)
    {
        if (record.Notes.Count >= IncidentWorkflowRules.MaxNotesPerIncident)
        {
            throw new InvalidOperationException(
                $"Incident '{record.IncidentId}' has reached the maximum of {IncidentWorkflowRules.MaxNotesPerIncident} investigation notes.");
        }
    }

    private static string? ValidateOptionalNote(string? rawNote)
    {
        if (string.IsNullOrWhiteSpace(rawNote))
        {
            return null;
        }

        string trimmed = rawNote.Trim();
        if (trimmed.Length > IncidentWorkflowRules.MaxNoteLength)
        {
            throw new ArgumentException($"Note content cannot exceed {IncidentWorkflowRules.MaxNoteLength} characters.");
        }

        return trimmed;
    }

    private static string? NormalizeOptionalBounded(string? raw, int maxLength, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > maxLength)
        {
            throw new ArgumentException($"{fieldName} cannot exceed {maxLength} characters.");
        }

        return trimmed;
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

    private PersistedIncidentRecord? FindIncidentNoLock(string incidentId)
    {
        string trimmed = incidentId.Trim();
        return _incidents.FirstOrDefault(i =>
            string.Equals(i.IncidentId, trimmed, StringComparison.OrdinalIgnoreCase));
    }

    private static PersistedIncidentRecord CloneRecord(PersistedIncidentRecord record) => new()
    {
        IncidentId = record.IncidentId,
        Title = record.Title,
        Severity = record.Severity,
        Status = record.Status,
        Description = record.Description,
        AssignedTo = record.AssignedTo,
        AssignedTier = record.AssignedTier,
        CreatedBy = record.CreatedBy,
        SourceIp = record.SourceIp,
        ResolutionReasonCode = record.ResolutionReasonCode,
        AcknowledgedAtUtc = record.AcknowledgedAtUtc,
        ResolvedAtUtc = record.ResolvedAtUtc,
        ResolvedBy = record.ResolvedBy,
        SlaBreachEscalated = record.SlaBreachEscalated,
        SlaBreachEscalatedAtUtc = record.SlaBreachEscalatedAtUtc,
        RelatedLogIds = new List<string>(record.RelatedLogIds),
        MitreTechniques = new List<string>(record.MitreTechniques),
        Notes = new List<IncidentNoteDto>(record.Notes),
        AssignmentHistory = new List<IncidentAssignmentAuditDto>(record.AssignmentHistory),
        TransitionHistory = new List<IncidentTransitionAuditDto>(record.TransitionHistory),
        CreatedAtUtc = record.CreatedAtUtc,
        UpdatedAtUtc = record.UpdatedAtUtc
    };

    private void PersistReplacementNoLock(PersistedIncidentRecord existing, PersistedIncidentRecord replacement)
    {
        int idx = _incidents.IndexOf(existing);
        if (_controlPlaneStore != null)
        {
            _controlPlaneStore.UpsertIncident(ToStoreRecord(replacement));
            if (idx >= 0)
            {
                _incidents[idx] = replacement;
            }
        }
        else
        {
            var nextList = new List<PersistedIncidentRecord>(_incidents);
            if (idx >= 0)
            {
                nextList[idx] = replacement;
            }
            SaveToDiskAtomicNoLock(nextList);
            if (idx >= 0)
            {
                _incidents[idx] = replacement;
            }
        }
    }

    private static SecurityIncidentDto ToDto(PersistedIncidentRecord record, IncidentSlaConfigDto slaConfig, DateTimeOffset nowUtc)
    {
        var sla = IncidentSlaCalculator.Evaluate(
            record.Severity,
            record.Status,
            record.CreatedAtUtc,
            record.AcknowledgedAtUtc,
            record.ResolvedAtUtc,
            record.SlaBreachEscalated,
            record.SlaBreachEscalatedAtUtc,
            slaConfig,
            nowUtc);

        return new SecurityIncidentDto
        {
            IncidentId = record.IncidentId,
            Title = record.Title,
            Severity = record.Severity,
            Status = record.Status,
            Description = record.Description,
            AssignedTo = record.AssignedTo,
            AssignedTier = record.AssignedTier,
            CreatedBy = record.CreatedBy,
            SourceIp = record.SourceIp,
            ResolutionReasonCode = record.ResolutionReasonCode,
            AcknowledgedAtUtc = record.AcknowledgedAtUtc,
            ResolvedAtUtc = record.ResolvedAtUtc,
            ResolvedBy = record.ResolvedBy,
            AllowedNextStatuses = IncidentWorkflowRules.GetAllowedTransitions(record.Status),
            Sla = sla,
            RelatedLogIds = record.RelatedLogIds.ToList().AsReadOnly(),
            MitreTechniques = record.MitreTechniques.ToList().AsReadOnly(),
            Notes = record.Notes.ToList().AsReadOnly(),
            AssignmentHistory = record.AssignmentHistory.ToList().AsReadOnly(),
            TransitionHistory = record.TransitionHistory.ToList().AsReadOnly(),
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
                Description = item.Description ?? string.Empty,
                AssignedTo = item.AssignedTo,
                AssignedTier = item.AssignedTier,
                CreatedBy = string.IsNullOrWhiteSpace(item.CreatedBy) ? "system" : item.CreatedBy,
                SourceIp = item.SourceIp,
                ResolutionReasonCode = item.ResolutionReasonCode,
                AcknowledgedAtUtc = item.AcknowledgedAtUtc,
                ResolvedAtUtc = item.ResolvedAtUtc,
                ResolvedBy = item.ResolvedBy,
                SlaBreachEscalated = item.SlaBreachEscalated,
                SlaBreachEscalatedAtUtc = item.SlaBreachEscalatedAtUtc,
                RelatedLogIds = item.RelatedLogIds?.ToList() ?? new List<string>(),
                MitreTechniques = item.MitreTechniques?.ToList() ?? new List<string>(),
                Notes = item.Notes?.ToList() ?? new List<IncidentNoteDto>(),
                AssignmentHistory = item.AssignmentHistory?.ToList() ?? new List<IncidentAssignmentAuditDto>(),
                TransitionHistory = item.TransitionHistory?.ToList() ?? new List<IncidentTransitionAuditDto>(),
                CreatedAtUtc = item.CreatedAtUtc,
                UpdatedAtUtc = item.UpdatedAtUtc
            });
        }

        var storedSla = _controlPlaneStore.LoadSettingJson(SlaConfigSettingKey);
        if (storedSla != null && !string.IsNullOrWhiteSpace(storedSla.SettingValueJson))
        {
            try
            {
                var deserialized = AotJson.Deserialize<IncidentSlaConfigDto>(storedSla.SettingValueJson, JsonOptions);
                if (deserialized != null)
                {
                    _slaConfig = deserialized.DeepCopy();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogWarning(ex, "Stored incident SLA config JSON was malformed; falling back to defaults.");
            }
        }

        _storeLoaded = true;
    }

    private static ControlPlaneIncidentRecord ToStoreRecord(PersistedIncidentRecord record) => new()
    {
        IncidentId = record.IncidentId,
        Title = record.Title,
        Severity = record.Severity,
        Status = record.Status,
        Description = record.Description,
        AssignedTo = record.AssignedTo,
        AssignedTier = record.AssignedTier,
        CreatedBy = record.CreatedBy,
        SourceIp = record.SourceIp,
        ResolutionReasonCode = record.ResolutionReasonCode,
        AcknowledgedAtUtc = record.AcknowledgedAtUtc,
        ResolvedAtUtc = record.ResolvedAtUtc,
        ResolvedBy = record.ResolvedBy,
        SlaBreachEscalated = record.SlaBreachEscalated,
        SlaBreachEscalatedAtUtc = record.SlaBreachEscalatedAtUtc,
        RelatedLogIds = record.RelatedLogIds.ToList().AsReadOnly(),
        MitreTechniques = record.MitreTechniques.ToList().AsReadOnly(),
        Notes = record.Notes.ToList().AsReadOnly(),
        AssignmentHistory = record.AssignmentHistory.ToList().AsReadOnly(),
        TransitionHistory = record.TransitionHistory.ToList().AsReadOnly(),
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
                foreach (var rec in loaded.Where(i => !string.IsNullOrWhiteSpace(i.IncidentId)))
                {
                    rec.RelatedLogIds ??= new List<string>();
                    rec.MitreTechniques ??= new List<string>();
                    rec.Notes ??= new List<IncidentNoteDto>();
                    rec.AssignmentHistory ??= new List<IncidentAssignmentAuditDto>();
                    rec.TransitionHistory ??= new List<IncidentTransitionAuditDto>();
                    _incidents.Add(rec);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load persisted security incidents from '{Path}'.", _incidentsFilePath);
        }
    }

    private void SaveToDiskAtomicNoLock(List<PersistedIncidentRecord> snapshot)
    {
        string? dir = Path.GetDirectoryName(_incidentsFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_incidentsFilePath}.{Guid.NewGuid():N}.tmp";
        string json = AotJson.Serialize(snapshot, JsonOptions);
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, _incidentsFilePath, overwrite: true);
    }

    private void LoadSlaConfigFromDiskNoLock()
    {
        if (!File.Exists(_slaConfigFilePath))
        {
            return;
        }

        try
        {
            string json = File.ReadAllText(_slaConfigFilePath, Encoding.UTF8);
            var loaded = AotJson.Deserialize<IncidentSlaConfigDto>(json, JsonOptions);
            if (loaded != null)
            {
                _slaConfig = loaded.DeepCopy();
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load persisted incident SLA config from '{Path}'.", _slaConfigFilePath);
        }
    }

    private void SaveSlaConfigToDiskAtomicNoLock(IncidentSlaConfigDto config)
    {
        string? dir = Path.GetDirectoryName(_slaConfigFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_slaConfigFilePath}.{Guid.NewGuid():N}.tmp";
        string json = AotJson.Serialize(config, JsonOptions);
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, _slaConfigFilePath, overwrite: true);
    }

    private void AuditWorkflowEvent(string eventName, string actor, string payload)
    {
        if (_ledger == null)
        {
            return;
        }

        try
        {
            var entry = new TumLogEntry
            {
                EventName = eventName,
                StandardAction = eventName,
                Category = LogCategory.AuditTrail,
                Severity = eventName == "INCIDENT.SLA_BREACHED" ? "Warning" : "Information",
                ApplicationName = "TUM-SIEM-INCIDENTS",
                UserId = actor,
                TimestampUtc = _timeProvider.GetUtcNow(),
                PayloadSanitized = payload
            };
            _ledger.AppendEntryAsync(entry, CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Incident workflow audit record '{EventName}' could not be written to WORM ledger.", eventName);
        }
    }

    private static RiskSeverityBand MapSeverityToBand(string severity) => severity.Trim().ToLowerInvariant() switch
    {
        "critical" => RiskSeverityBand.Critical,
        "high" => RiskSeverityBand.High,
        "medium" => RiskSeverityBand.Medium,
        _ => RiskSeverityBand.Low
    };

    private static double MapSeverityToRiskScore(string severity) => severity.Trim().ToLowerInvariant() switch
    {
        "critical" => 90,
        "high" => 75,
        "medium" => 60,
        _ => 45
    };
}

/// <summary>
/// Periodically checks active incident SLAs across all registered tenant instances and triggers one-time breach escalations.
/// </summary>
public sealed class IncidentSlaMonitor : BackgroundService
{
    private readonly Func<IEnumerable<(string TenantId, IIncidentManagementService Service)>> _tenantServices;
    private readonly ILogger<IncidentSlaMonitor> _logger;
    private readonly TimeSpan _interval;

    public IncidentSlaMonitor(
        Func<IEnumerable<(string TenantId, IIncidentManagementService Service)>> tenantServices,
        ILogger<IncidentSlaMonitor> logger,
        TimeSpan? interval = null)
    {
        _tenantServices = tenantServices ?? throw new ArgumentNullException(nameof(tenantServices));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _interval = interval ?? TimeSpan.FromSeconds(30);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_interval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                foreach (var (tenantId, service) in _tenantServices())
                {
                    try
                    {
                        using (TenantScope.Use(tenantId))
                        {
                            await service.EvaluateSlaBreachesAsync(stoppingToken).ConfigureAwait(false);
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        _logger.LogWarning(ex, "Incident SLA check failed for tenant '{TenantId}'; retrying at the next tick.", LogText.Sanitize(tenantId));
                    }
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }
}

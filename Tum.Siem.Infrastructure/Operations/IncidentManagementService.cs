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
    private const string BreachEventName = "INCIDENT.SLA_BREACHED";
    private static readonly TimeSpan BreachClaimLease = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan NotifyRetryDelay = TimeSpan.FromMinutes(5);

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
        public string? AssignedTier { get; set; }
        public string CreatedBy { get; set; } = "system";
        public string? SourceIp { get; set; }
        public string? ResolutionReasonCode { get; set; }
        public DateTimeOffset? AcknowledgedAtUtc { get; set; }
        public DateTimeOffset? ResolvedAtUtc { get; set; }
        public string? ResolvedBy { get; set; }
        public bool SlaBreachEscalated { get; set; }
        public DateTimeOffset? SlaBreachEscalatedAtUtc { get; set; }
        public DateTimeOffset? SlaBreachNotifiedAtUtc { get; set; }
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
    private readonly Func<AlertNotification, CancellationToken, Task<bool>>? _slaNotifier;
    private readonly ITamperProofLogStorage? _ledger;
    private readonly object _lock = new();
    private readonly List<PersistedIncidentRecord> _incidents = new();
    private readonly HashSet<string> _escalating = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _breachPending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _notifyRetryAfter = new(StringComparer.OrdinalIgnoreCase);
    // Breaches this instance recorded but has not yet stored as notified: what was recorded, so a retry sends the same
    // alert even if the policy changed since.
    private readonly Dictionary<string, (string Kinds, IncidentSlaDto Sla)> _recordedBreach = new(StringComparer.OrdinalIgnoreCase);
    // Alerts a destination accepted whose notified flag is not stored yet: never sent again while the write is retried.
    private readonly HashSet<string> _deliveredUnstored = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _sealedGate = new();
    private HashSet<string>? _sealedBreachIds;
    private IncidentSlaConfigDto _slaConfig = IncidentSlaConfigDto.CreateDefault();
    private bool _storeLoaded;

    /// <summary>
    /// How long one breach notification may run. It stays below the claim lease, so another replica cannot take over
    /// the claim and send the same escalation while this holder is still delivering it.
    /// </summary>
    internal TimeSpan NotifyDeadline { get; set; } = BreachClaimLease - TimeSpan.FromMinutes(1);

    /// <summary>How many breach delivery states this instance still holds (pending, retry timers, memos); for tests.</summary>
    internal int PendingBreachStateCount
    {
        get
        {
            lock (_lock)
            {
                return _breachPending.Count + _notifyRetryAfter.Count + _deliveredUnstored.Count + _recordedBreach.Count;
            }
        }
    }

    public IncidentManagementService(
        IOptions<SiemServerOptions> options,
        ILogger<IncidentManagementService> logger,
        TimeProvider? timeProvider = null,
        IControlPlaneStore? controlPlaneStore = null,
        Func<AlertNotification, CancellationToken, Task<bool>>? slaNotifier = null,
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
        _slaNotifier = slaNotifier;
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

            // Counters come from the records and their SLA summaries; the notes and histories are copied (under the lock)
            // only for the cases that pass the filters, not for every case held.
            var evaluated = _incidents
                .Select(r => (Record: r, SlaStatus: EvaluateSla(r, now).Status))
                .ToList();

            int totalCount = evaluated.Count;
            int openCount = evaluated.Count(i => string.Equals(i.Record.Status, "open", StringComparison.OrdinalIgnoreCase));
            int investigatingCount = evaluated.Count(i => string.Equals(i.Record.Status, "investigating", StringComparison.OrdinalIgnoreCase));
            int containedCount = evaluated.Count(i => string.Equals(i.Record.Status, "contained", StringComparison.OrdinalIgnoreCase));
            int resolvedCount = evaluated.Count(i => string.Equals(i.Record.Status, "resolved", StringComparison.OrdinalIgnoreCase));
            int falsePositiveCount = evaluated.Count(i => string.Equals(i.Record.Status, "false_positive", StringComparison.OrdinalIgnoreCase));
            int slaOkCount = evaluated.Count(i => string.Equals(i.SlaStatus, IncidentSlaStatuses.Ok, StringComparison.OrdinalIgnoreCase));
            int slaAtRiskCount = evaluated.Count(i => string.Equals(i.SlaStatus, IncidentSlaStatuses.AtRisk, StringComparison.OrdinalIgnoreCase));
            int slaBreachedCount = evaluated.Count(i => string.Equals(i.SlaStatus, IncidentSlaStatuses.Breached, StringComparison.OrdinalIgnoreCase));

            IEnumerable<(PersistedIncidentRecord Record, string SlaStatus)> query = evaluated;
            if (normalizedStatus != null)
            {
                query = query.Where(i => string.Equals(i.Record.Status, normalizedStatus, StringComparison.OrdinalIgnoreCase));
            }

            if (trimmedAssignee != null)
            {
                if (string.Equals(trimmedAssignee, "unassigned", StringComparison.OrdinalIgnoreCase))
                {
                    query = query.Where(i => string.IsNullOrWhiteSpace(i.Record.AssignedTo));
                }
                else
                {
                    query = query.Where(i => string.Equals(i.Record.AssignedTo, trimmedAssignee, StringComparison.OrdinalIgnoreCase));
                }
            }

            if (filterUnassignedTier)
            {
                query = query.Where(i => string.IsNullOrWhiteSpace(i.Record.AssignedTier));
            }
            else if (normalizedTier != null)
            {
                query = query.Where(i => string.Equals(i.Record.AssignedTier, normalizedTier, StringComparison.OrdinalIgnoreCase));
            }

            if (normalizedSla != null)
            {
                query = query.Where(i => string.Equals(i.SlaStatus, normalizedSla, StringComparison.OrdinalIgnoreCase));
            }

            var items = query
                .Select(i => ToDto(i.Record, config, now))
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
            Category = NormalizeOptionalBounded(request.Category, 64, "Category"),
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

    public SecurityIncidentDto? UpdateIncident(string incidentId, UpdateIncidentRequest request, string actor, bool selfAssignOnly = false)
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

            if (selfAssignOnly && (request.AssignedTo != null || tierSpecified))
            {
                EnsureSelfAssignment(record, nextAssignedTo, nextAssignedTier, safeActor);
            }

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

    public SecurityIncidentDto? AssignIncident(string incidentId, AssignIncidentRequest request, string actor, bool selfAssignOnly = false)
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

            if (selfAssignOnly)
            {
                // An analyst may only take an unassigned case (or keep their own), never one claimed meanwhile.
                if (!string.IsNullOrWhiteSpace(record.AssignedTo) &&
                    !string.Equals(record.AssignedTo, safeActor, StringComparison.OrdinalIgnoreCase))
                {
                    throw new IncidentAssignmentDeniedException(
                        "Reassigning an incident currently owned by another analyst requires administrator or SOC lead permission.");
                }

                EnsureSelfAssignment(record, nextAssignee, nextTier, safeActor);
            }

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

    public bool ResolveAutomatically(string incidentId, string? resolutionReasonCode, string note, string actor)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return true;
        }

        string? noteContent = ValidateOptionalNote(note);
        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();
        var transitions = new List<IncidentTransitionAuditDto>(2);
        string resolvedId;

        // One step under the lock against the current case: an analyst's close in between cannot be reopened.
        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = FindIncidentNoLock(incidentId);
            if (record == null || IncidentWorkflowRules.IsClosingStatus(record.Status))
            {
                return true;
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            string? nextResolutionReason = record.ResolutionReasonCode;
            DateTimeOffset? nextAckUtc = record.AcknowledgedAtUtc;
            DateTimeOffset? nextResolvedUtc = record.ResolvedAtUtc;
            string? nextResolvedBy = record.ResolvedBy;
            string fromStatus = record.Status;

            if (!IncidentWorkflowRules.CanTransition(fromStatus, "resolved"))
            {
                ValidateTransitionNoLock(fromStatus, "investigating", null, out _);
                ApplyTransitionMetadata(fromStatus, "investigating", null, safeActor, now,
                    ref nextResolutionReason, ref nextAckUtc, ref nextResolvedUtc, ref nextResolvedBy);
                transitions.Add(new IncidentTransitionAuditDto
                {
                    TransitionId = $"trn-{Guid.NewGuid().ToString("N")[..10]}",
                    Actor = safeActor,
                    ChangedAtUtc = now,
                    FromStatus = fromStatus,
                    ToStatus = "investigating"
                });
                fromStatus = "investigating";
            }

            ValidateTransitionNoLock(fromStatus, "resolved", resolutionReasonCode, out string? canonicalReason);
            ApplyTransitionMetadata(fromStatus, "resolved", canonicalReason, safeActor, now,
                ref nextResolutionReason, ref nextAckUtc, ref nextResolvedUtc, ref nextResolvedBy);
            // The explanation always goes into the transition audit; a full timeline does not block the recovery.
            transitions.Add(new IncidentTransitionAuditDto
            {
                TransitionId = $"trn-{Guid.NewGuid().ToString("N")[..10]}",
                Actor = safeActor,
                ChangedAtUtc = now,
                FromStatus = fromStatus,
                ToStatus = "resolved",
                ResolutionReasonCode = canonicalReason,
                Note = noteContent
            });

            var candidate = CloneRecord(record);
            candidate.Status = "resolved";
            candidate.ResolutionReasonCode = nextResolutionReason;
            candidate.AcknowledgedAtUtc = nextAckUtc;
            candidate.ResolvedAtUtc = nextResolvedUtc;
            candidate.ResolvedBy = nextResolvedBy;
            candidate.UpdatedAtUtc = now;
            if (noteContent != null && record.Notes.Count < IncidentWorkflowRules.MaxNotesPerIncident)
            {
                candidate.Notes.Add(new IncidentNoteDto
                {
                    NoteId = $"note-{Guid.NewGuid().ToString("N")[..10]}",
                    Author = safeActor,
                    Content = noteContent,
                    CreatedAtUtc = now
                });
            }

            candidate.TransitionHistory.AddRange(transitions);
            PersistReplacementNoLock(record, candidate);
            resolvedId = candidate.IncidentId;
        }

        foreach (var transition in transitions)
        {
            AuditWorkflowEvent("INCIDENT.TRANSITIONED", safeActor,
                $"incident={LogText.Sanitize(resolvedId)} from={transition.FromStatus} to={transition.ToStatus} reason={LogText.Sanitize(transition.ResolutionReasonCode ?? "(none)")}");
        }

        _logger.LogInformation("Automatically resolved security incident '{IncidentId}' by '{Actor}'.",
            LogText.Sanitize(resolvedId), LogText.Sanitize(safeActor));
        return true;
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
        var candidates = new List<string>();

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            foreach (var record in _incidents)
            {
                if (record.SlaBreachEscalated && record.SlaBreachNotifiedAtUtc != null)
                {
                    continue;
                }

                // An alert was sent but the ledger record is not confirmed (a restart or another replica's progress
                // can leave only the notified mark): the record is still owed, whatever the case looks like now.
                if (record.SlaBreachNotifiedAtUtc != null && !record.SlaBreachEscalated)
                {
                    candidates.Add(record.IncidentId);
                    continue;
                }

                // A breach already being delivered stays pending even if the case is closed in the meantime. A closed
                // case is a breach only by its recorded completion times; without them its outcome is unknown.
                if (record.SlaBreachEscalated || _breachPending.Contains(record.IncidentId) ||
                    EvaluateSla(record, now).Status == IncidentSlaStatuses.Breached)
                {
                    candidates.Add(record.IncidentId);
                }
            }
        }

        int escalatedCount = 0;
        foreach (string incidentId in candidates)
        {
            // A cancelled scan starts no further case: its ledger append could not be undone.
            cancellationToken.ThrowIfCancellationRequested();

            // Reserve only when processing starts, so an aborted tick leaves nothing else reserved.
            lock (_lock)
            {
                if (!_escalating.Add(incidentId))
                {
                    continue;
                }
            }

            try
            {
                if (await EscalateBreachAsync(incidentId, now, cancellationToken).ConfigureAwait(false))
                {
                    escalatedCount++;
                }
            }
            finally
            {
                lock (_lock)
                {
                    _escalating.Remove(incidentId);
                }
            }
        }

        return escalatedCount;
    }

    private IncidentSlaDto EvaluateSla(PersistedIncidentRecord record, DateTimeOffset now) => IncidentSlaCalculator.Evaluate(
        record.Severity,
        record.Status,
        record.CreatedAtUtc,
        record.AcknowledgedAtUtc,
        record.ResolvedAtUtc,
        record.SlaBreachEscalated,
        record.SlaBreachEscalatedAtUtc,
        _slaConfig,
        now);

    /// <summary>
    /// Runs the pending steps of one breach (WORM record, then notification). Each step is persisted on its own
    /// success and retried otherwise. Returns true when the breach was newly recorded and flagged.
    /// </summary>
    private async Task<bool> EscalateBreachAsync(string incidentId, DateTimeOffset now, CancellationToken cancellationToken)
    {
        PersistedIncidentRecord record;
        IncidentSlaDto sla;
        lock (_lock)
        {
            var found = FindIncidentNoLock(incidentId);
            if (found == null || (found.SlaBreachEscalated && found.SlaBreachNotifiedAtUtc != null))
            {
                return false;
            }

            record = found;
            sla = EvaluateSla(record, now);
        }

        bool recorded = record.SlaBreachEscalated;
        bool notified = record.SlaBreachNotifiedAtUtc != null;
        lock (_lock)
        {
            notified |= _deliveredUnstored.Contains(incidentId);
        }

        // Stamp the claim when it is taken: earlier cases in this scan may have used part of the lease already.
        DateTimeOffset claimedAt = _timeProvider.GetUtcNow();
        DateTimeOffset? claimToken = null;
        if (_controlPlaneStore != null)
        {
            var claim = _controlPlaneStore.ClaimIncidentSlaBreach(incidentId, claimedAt, BreachClaimLease);
            if (claim == null)
            {
                // Held by another replica, or finished by one: take over whatever it has stored.
                RefreshSlaProgressFromStore(incidentId);
                return false;
            }

            recorded |= claim.Escalated;
            notified |= claim.Notified;
            claimToken = claim.ClaimedAtUtc;
        }

        try
        {
            bool retryWaiting;
            string breachKinds;
            lock (_lock)
            {
                _breachPending.Add(incidentId);
                retryWaiting = _notifyRetryAfter.TryGetValue(incidentId, out var retryAfter) && now < retryAfter;

                // A retry sends what was recorded; only a breach not yet recorded is classified by the current policy.
                if (_recordedBreach.TryGetValue(incidentId, out var memo))
                {
                    (breachKinds, sla) = memo;
                }
                else
                {
                    breachKinds = DescribeBreach(sla);
                }
            }

            bool newlyRecorded = !recorded && RecordBreach(record, sla, breachKinds, cancellationToken);
            recorded |= newlyRecorded;
            if (newlyRecorded)
            {
                lock (_lock)
                {
                    _recordedBreach[incidentId] = (breachKinds, sla);
                }
            }

            // Store the confirmed ledger record before waiting on delivery, so a cancelled or failed notification
            // cannot leave it unflagged. A failed write is retried below and on later ticks; it must not hold up
            // the alert.
            bool flagged = false;
            if (newlyRecorded)
            {
                try
                {
                    flagged = PersistBreachProgress(incidentId, recorded: true, notified: false, now, out bool exists);
                    if (!exists)
                    {
                        return false;   // deleted by another replica: nothing left to alert on
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Could not store the SLA breach flag for incident '{IncidentId}'; it will be retried.", LogText.Sanitize(incidentId));
                }
            }

            if (!notified && !retryWaiting && _controlPlaneStore != null && !RefreshSlaProgressFromStore(incidentId))
            {
                return false;   // deleted by another replica since the claim: nothing may be sent for it
            }

            if (!notified && !retryWaiting)
            {
                notified = await NotifyBreachAsync(record, sla, breachKinds, now, claimedAt, cancellationToken).ConfigureAwait(false);
                lock (_lock)
                {
                    // A case deleted while the alert was in flight has nothing left to retry.
                    if (FindIncidentNoLock(incidentId) == null)
                    {
                        ForgetBreachNoLock(incidentId);
                    }
                    else if (notified)
                    {
                        _notifyRetryAfter.Remove(incidentId);
                        _deliveredUnstored.Add(incidentId);
                    }
                    else
                    {
                        // Count the delay from the failure: the dispatch itself can outlast it.
                        _notifyRetryAfter[incidentId] = _timeProvider.GetUtcNow() + NotifyRetryDelay;
                    }
                }
            }

            flagged |= PersistBreachProgress(incidentId, recorded, notified, now, out _);
            return flagged && newlyRecorded;
        }
        finally
        {
            _controlPlaneStore?.ReleaseIncidentSlaBreachClaim(incidentId, claimToken);
        }
    }

    /// <summary>
    /// Brings this replica's cached copy of one case up to the SLA steps the shared store holds: another replica may have
    /// escalated or notified it, or deleted it. Returns false when the case no longer exists. A case another replica merely
    /// holds a claim on is left as it is.
    /// </summary>
    private bool RefreshSlaProgressFromStore(string incidentId)
    {
        if (_controlPlaneStore == null)
        {
            return true;
        }

        IncidentSlaBreachProgress? stored;
        try
        {
            stored = _controlPlaneStore.ReadIncidentSlaBreachProgress(incidentId);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not read the SLA breach progress of incident '{IncidentId}' from the shared store.", LogText.Sanitize(incidentId));
            return true;   // unknown: the claim and the progress write still guard the case
        }

        lock (_lock)
        {
            var current = FindIncidentNoLock(incidentId);
            if (stored == null)
            {
                if (current != null)
                {
                    _incidents.Remove(current);
                }

                ForgetBreachNoLock(incidentId);
                return false;
            }

            if (current == null)
            {
                return false;
            }

            bool escalated = stored.EscalatedAtUtc != null && !current.SlaBreachEscalated;
            bool notified = stored.NotifiedAtUtc != null && current.SlaBreachNotifiedAtUtc == null;
            if (escalated || notified)
            {
                var updated = CloneRecord(current);
                if (escalated)
                {
                    updated.SlaBreachEscalated = true;
                    updated.SlaBreachEscalatedAtUtc = stored.EscalatedAtUtc;
                }

                if (notified)
                {
                    updated.SlaBreachNotifiedAtUtc = stored.NotifiedAtUtc;
                }

                _incidents[_incidents.IndexOf(current)] = updated;
                if (stored.NotifiedAtUtc != null && updated.SlaBreachEscalated)
                {
                    ForgetBreachNoLock(incidentId);
                }
                else if (stored.NotifiedAtUtc != null)
                {
                    // Notification alone does not prove the escalation reached the ledger: keep that record pending
                    // (and its memo) so it is retried, but never send the alert again.
                    _notifyRetryAfter.Remove(incidentId);
                    _deliveredUnstored.Remove(incidentId);
                }
                else if (escalated)
                {
                    _breachPending.Remove(incidentId);
                }
            }

            return true;
        }
    }

    private static string DescribeBreach(IncidentSlaDto sla)
    {
        if (sla.ResponseBreached && sla.ResolutionBreached)
        {
            return "response & resolution";
        }

        return sla.ResponseBreached ? "response" : "resolution";
    }

    /// <summary>
    /// Stores the completed breach steps; true when this call set the escalation flag. <paramref name="exists"/> is
    /// false when the case is gone (deleted here or, as the store reports, by another replica).
    /// </summary>
    private bool PersistBreachProgress(string incidentId, bool recorded, bool notified, DateTimeOffset now, out bool exists)
    {
        lock (_lock)
        {
            var current = FindIncidentNoLock(incidentId);
            exists = current != null;
            if (current == null)
            {
                ForgetBreachNoLock(incidentId);
                return false;
            }

            bool flag = recorded && !current.SlaBreachEscalated;
            bool markNotified = notified && current.SlaBreachNotifiedAtUtc == null;
            if (flag || markNotified)
            {
                var updated = CloneRecord(current);
                if (flag)
                {
                    updated.SlaBreachEscalated = true;
                    updated.SlaBreachEscalatedAtUtc = now;
                }

                if (markNotified)
                {
                    updated.SlaBreachNotifiedAtUtc = now;
                }

                // A note or edit made while the alert was in flight is newer than this scan: never move the case back.
                updated.UpdatedAtUtc = current.UpdatedAtUtc > now ? current.UpdatedAtUtc : now;
                if (_controlPlaneStore != null)
                {
                    // Write only the SLA columns: this cached copy may predate another replica's notes or deletion. The
                    // store keeps the later of its own and this timestamp.
                    bool stored = _controlPlaneStore.MarkIncidentSlaBreachProgress(
                        incidentId,
                        flag ? now : null,
                        markNotified ? now : null,
                        updated.UpdatedAtUtc);
                    if (!stored)
                    {
                        _incidents.Remove(current);
                        ForgetBreachNoLock(incidentId);
                        exists = false;
                        return false;
                    }

                    _incidents[_incidents.IndexOf(current)] = updated;
                }
                else
                {
                    PersistReplacementNoLock(current, updated);
                }
            }

            if (recorded)
            {
                _breachPending.Remove(incidentId);
            }

            if (notified)
            {
                // The notified flag is stored now (or already was): nothing about this breach is owed any more.
                _deliveredUnstored.Remove(incidentId);
                _recordedBreach.Remove(incidentId);
            }

            return flag;
        }
    }

    private void ForgetBreachNoLock(string incidentId)
    {
        _breachPending.Remove(incidentId);
        _notifyRetryAfter.Remove(incidentId);
        _deliveredUnstored.Remove(incidentId);
        _recordedBreach.Remove(incidentId);
    }

    /// <summary>
    /// Appends the breach to the WORM ledger once per incident: the entry id is derived from the incident, so a
    /// retry after a failed flag write (even after a restart) finds the sealed entry instead of appending again.
    /// </summary>
    private bool RecordBreach(PersistedIncidentRecord record, IncidentSlaDto sla, string breachKinds, CancellationToken cancellationToken)
    {
        _logger.LogWarning(
            "Incident SLA breached ({BreachKinds}): '{IncidentId}' ({Severity}) assignee={Assignee} tier={Tier} responseDue={ResponseDue:O} resolutionDue={ResolutionDue:O}",
            breachKinds,
            LogText.Sanitize(record.IncidentId),
            LogText.Sanitize(record.Severity),
            LogText.Sanitize(record.AssignedTo ?? "(unassigned)"),
            LogText.Sanitize(record.AssignedTier ?? "(none)"),
            sla.ResponseDueUtc,
            sla.ResolutionDueUtc);

        if (_ledger == null)
        {
            return true;
        }

        string logId = $"sla-breach-{record.IncidentId}";
        lock (_sealedGate)
        {
            if (_sealedBreachIds?.Contains(logId) == true)
            {
                return true;
            }

            // The cache only proves presence. Before appending, read the ledger again: another writer holding a
            // later claim may have sealed this breach after the cache was filled.
            try
            {
                _sealedBreachIds = _ledger.ReadSealedEntries()
                    .Where(e => e.EventName == BreachEventName)
                    .Select(e => e.LogId)
                    .ToHashSet(StringComparer.Ordinal);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Could not read the WORM ledger; the SLA breach record stays pending.");
                return false;
            }

            if (_sealedBreachIds.Contains(logId))
            {
                return true;
            }

            bool appended = AuditWorkflowEvent(
                BreachEventName,
                "sla-monitor",
                $"incident={LogText.Sanitize(record.IncidentId)} severity={record.Severity} breach={breachKinds} responseDue={sla.ResponseDueUtc:O} resolutionDue={sla.ResolutionDueUtc:O}",
                logId,
                cancellationToken);
            if (appended)
            {
                _sealedBreachIds.Add(logId);
            }

            return appended;
        }
    }

    /// <summary>True when nothing more needs sending; false keeps the notification pending for a later tick.</summary>
    private async Task<bool> NotifyBreachAsync(
        PersistedIncidentRecord record,
        IncidentSlaDto sla,
        string breachKinds,
        DateTimeOffset now,
        DateTimeOffset claimedAt,
        CancellationToken cancellationToken)
    {
        if (_slaNotifier == null)
        {
            return true;
        }

        // Stop before the claim lease can lapse, counting the work since the claim was taken and leaving time for the
        // progress write; an undelivered alert is retried by whoever claims it next.
        TimeSpan budget = claimedAt + NotifyDeadline - _timeProvider.GetUtcNow();
        if (budget <= TimeSpan.Zero)
        {
            _logger.LogWarning("The SLA breach claim on incident '{IncidentId}' has too little time left to send its alert; it will be retried.", LogText.Sanitize(record.IncidentId));
            return false;
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(budget);
        try
        {
            return await _slaNotifier(new AlertNotification
            {
                // Stable per breach, so a channel's idempotency key and the per-channel delivery record survive a retry.
                AlertId = $"sla-breach-{record.IncidentId}",
                Title = $"Incident SLA breached ({breachKinds}): {record.IncidentId}",
                Description = $"Incident '{LogText.Sanitize(record.Title)}' ({record.Severity}) breached its {breachKinds} SLA target (response due {sla.ResponseDueUtc:u}, resolution due {sla.ResolutionDueUtc:u}).",
                SeverityBand = MapSeverityToBand(record.Severity),
                RiskScore = MapSeverityToRiskScore(record.Severity),
                TimestampUtc = now,
                ClientIp = record.SourceIp ?? "0.0.0.0",
                ApplicationName = "TUM-SIEM-INCIDENTS",
                StandardAction = $"INCIDENT_SLA_BREACH:{record.IncidentId}"
            }, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning("Alert dispatch for SLA breach on incident '{IncidentId}' ran past its deadline; it will be retried.", LogText.Sanitize(record.IncidentId));
            return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Alert dispatch for SLA breach on incident '{IncidentId}' failed; it will be retried.", LogText.Sanitize(record.IncidentId));
            return false;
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

            ForgetBreachNoLock(existing.IncidentId);
            _logger.LogInformation("Deleted security incident '{IncidentId}'.", LogText.Sanitize(existing.IncidentId));
            return true;
        }
    }

    private static void EnsureSelfAssignment(PersistedIncidentRecord record, string? nextAssignee, string? nextTier, string actor)
    {
        if (!string.Equals(record.AssignedTier, nextTier, StringComparison.OrdinalIgnoreCase))
        {
            throw new IncidentAssignmentDeniedException("Changing assignment tier queues requires administrator or SOC lead permission.");
        }

        if (!string.Equals(record.AssignedTo, nextAssignee, StringComparison.OrdinalIgnoreCase) &&
            !(string.IsNullOrWhiteSpace(record.AssignedTo) && string.Equals(nextAssignee, actor, StringComparison.OrdinalIgnoreCase)))
        {
            throw new IncidentAssignmentDeniedException("Reassigning incidents to or from other analysts requires administrator or SOC lead permission.");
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
            // A case closed without a recorded acknowledgement keeps it unknown: the close time is not when it was
            // acknowledged.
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
        Category = record.Category,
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
        SlaBreachNotifiedAtUtc = record.SlaBreachNotifiedAtUtc,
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
            // The status and ownership checks used this process's cached copy; another replica may have changed the
            // stored case since, so the write commits only if the stored status and assignee still match it.
            if (!_controlPlaneStore.UpsertIncidentIfUnchanged(ToStoreRecord(replacement), existing.Status, existing.AssignedTo))
            {
                _storeLoaded = false;   // reload the shared store on the next access
                throw new IncidentConcurrencyConflictException(
                    $"Incident '{existing.IncidentId}' was changed by another writer; reload it and try again.");
            }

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
            Category = record.Category,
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
            // Copies, not the stored entries: a caller that edits one must not change what the service holds and later saves.
            Notes = record.Notes.Select(n => n with { }).ToList().AsReadOnly(),
            AssignmentHistory = record.AssignmentHistory.Select(a => a with { }).ToList().AsReadOnly(),
            TransitionHistory = record.TransitionHistory.Select(h => h with { }).ToList().AsReadOnly(),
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
                AssignedTier = item.AssignedTier,
                CreatedBy = string.IsNullOrWhiteSpace(item.CreatedBy) ? "system" : item.CreatedBy,
                SourceIp = item.SourceIp,
                ResolutionReasonCode = item.ResolutionReasonCode,
                AcknowledgedAtUtc = item.AcknowledgedAtUtc,
                ResolvedAtUtc = item.ResolvedAtUtc,
                ResolvedBy = item.ResolvedBy,
                SlaBreachEscalated = item.SlaBreachEscalated,
                SlaBreachEscalatedAtUtc = item.SlaBreachEscalatedAtUtc,
                SlaBreachNotifiedAtUtc = item.SlaBreachNotifiedAtUtc,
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
        Category = record.Category,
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
        SlaBreachNotifiedAtUtc = record.SlaBreachNotifiedAtUtc,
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

    private bool AuditWorkflowEvent(string eventName, string actor, string payload, string? logId = null, CancellationToken cancellationToken = default)
    {
        if (_ledger == null)
        {
            return true;
        }

        try
        {
            var entry = new TumLogEntry
            {
                EventName = eventName,
                StandardAction = eventName,
                Category = LogCategory.AuditTrail,
                Severity = eventName == BreachEventName ? "Warning" : "Information",
                ApplicationName = "TUM-SIEM-INCIDENTS",
                UserId = actor,
                TimestampUtc = _timeProvider.GetUtcNow(),
                PayloadSanitized = payload
            };
            if (logId != null)
            {
                entry.LogId = logId;
            }

            _ledger.AppendEntryAsync(entry, cancellationToken).GetAwaiter().GetResult();
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;   // the caller asked to stop before the append was selected for commit
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Incident workflow audit record '{EventName}' could not be written to WORM ledger.", eventName);
            return false;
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

    /// <summary>
    /// The default tenant plus every tenant with state on disk, so SLA checks resume after a restart without
    /// waiting for that tenant's first request.
    /// </summary>
    public static IReadOnlyList<string> PersistedTenantIds(string storageDirectory)
    {
        var tenants = new List<string> { TenantIds.Default };
        string root = Path.Combine(storageDirectory, "tenants");
        if (Directory.Exists(root))
        {
            tenants.AddRange(Directory.GetDirectories(root)
                .Select(dir => Path.GetFileName(dir))
                .Where(id => TenantIds.IsValid(id) && id != TenantIds.Default));
        }

        return tenants;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_interval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                (string TenantId, IIncidentManagementService Service)[] targets;
                try
                {
                    targets = _tenantServices().ToArray();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _logger.LogWarning(ex, "Incident SLA tenant discovery failed; retrying at the next tick.");
                    continue;
                }

                foreach (var (tenantId, service) in targets)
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

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Pending AI containment proposals and their analyst decisions. AI output can only create proposals; approval needs an
/// authenticated actor and a justification, runs the configured <see cref="IContainmentExecutor"/> (none: recorded as
/// awaiting an executor), and every decision lands in the WORM ledger with the recommendation digest.
/// ponytail: proposals live in memory (capped, oldest decided first evicted); the WORM entries are the durable record.
/// </summary>
public sealed class ContainmentApprovalService : IContainmentApprovalService
{
    /// <summary>Default serializer settings, as the digest has always used (a stored digest must keep matching).</summary>
    private static readonly System.Text.Json.JsonSerializerOptions DigestJson = new();

    public const int MaxProposals = 2_000;
    public const int MinJustificationLength = 10;
    public const int MaxJustificationLength = 1_000;
    private const int BlastRadiusSample = 2_000;

    private readonly Dictionary<string, ContainmentProposalDto> _proposals = new(StringComparer.Ordinal);
    private readonly List<TumLogEntry> _auditBacklog = new();
    private readonly object _lock = new();
    private readonly ITamperProofLogStorage _storage;
    private readonly IContainmentExecutor? _executor;
    private readonly TimeProvider _time;
    private readonly OtActuationLock _otLock;

    public ContainmentApprovalService(ITamperProofLogStorage storage, IContainmentExecutor? executor = null, TimeProvider? timeProvider = null, OtActuationLock? otLock = null)
    {
        _otLock = otLock ?? new OtActuationLock();
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _executor = executor;
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<AiThreatAnalysisResponse> RegisterAsync(AiThreatAnalysisResponse analysis, string? requestedBy, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(analysis);
        if (analysis.ContainmentProposals.Count == 0)
        {
            return analysis;
        }

        var recent = await _storage.GetRecentEntriesAsync(BlastRadiusSample, cancellationToken).ConfigureAwait(false);
        string tenantId = (_storage as ILedgerStorageTargetProvider)?.CurrentTargetKey ?? TenantIds.Default;
        DateTimeOffset now = _time.GetUtcNow();
        var registered = analysis.ContainmentProposals.Select(p =>
        {
            int touched = recent.Count(e => Touches(p.Action, p.Target, e));
            bool otLocked = _otLock.Protects(p.Target, recent, tenantId);
            return p with
            {
                Id = Guid.NewGuid().ToString("N"),
                Status = otLocked ? ContainmentStatuses.OtSafetyLocked : ContainmentStatuses.Pending,
                ProposedBy = "ai",
                RequestedBy = requestedBy,
                ProposedAtUtc = now,
                AnalysisPromptSha256 = analysis.PromptSha256,
                // Structured (JSON) input, so field boundaries are unambiguous ("ops|svc" + "review" != "ops" + "svc|review").
                RecommendationDigest = Sha256(AotJson.Serialize(new[] { p.Action, p.Target, p.Reason, analysis.PromptSha256 }, DigestJson)),
                BlastRadiusEventCount = touched,
                BlastRadius = p.Action switch
                {
                    ContainmentActionKinds.IsolateHost => $"{touched} of the last {recent.Count} events came from host '{p.Target}'; isolating it cuts all of its traffic.",
                    ContainmentActionKinds.RevokeSession => $"{touched} of the last {recent.Count} events were by '{p.Target}'; their sessions and tokens end.",
                    _ => $"{touched} of the last {recent.Count} events involve '{p.Target}'; it would be blocked everywhere."
                },
                DecidedBy = null,
                DecidedAtUtc = null,
                Justification = null,
                Outcome = otLocked ? OtActuationLock.HandoffNotice : null
            };
        }).ToList();

        lock (_lock)
        {
            if (_proposals.Count + registered.Count > MaxProposals)
            {
                foreach (var old in _proposals.Values.OrderBy(p => p.Status == ContainmentStatuses.Pending).ThenBy(p => p.ProposedAtUtc)
                             .Take(_proposals.Count + registered.Count - MaxProposals).Select(p => p.Id).ToList())
                {
                    _proposals.Remove(old);
                }
            }

            foreach (var p in registered)
            {
                _proposals[p.Id] = p;
            }
        }

        return analysis with { ContainmentProposals = registered };
    }

    public IReadOnlyList<ContainmentProposalDto> List(string? status = null)
    {
        lock (_lock)
        {
            return _proposals.Values
                .Where(p => status == null || string.Equals(p.Status, status, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(p => p.ProposedAtUtc)
                .ToList();
        }
    }

    public Task<ContainmentProposalDto> ApproveAsync(string id, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(id, actor, justification, approve: true, cancellationToken);

    public Task<ContainmentProposalDto> RejectAsync(string id, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(id, actor, justification, approve: false, cancellationToken);

    private async Task<ContainmentProposalDto> DecideAsync(string id, string actor, string justification, bool approve, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            throw new ArgumentException("An authenticated operator is required to decide a containment proposal.");
        }

        string reason = LogText.Sanitize(justification?.Trim());
        if (reason.Length < MinJustificationLength || reason.Length > MaxJustificationLength)
        {
            throw new ArgumentException($"A justification of {MinJustificationLength}-{MaxJustificationLength} characters is required.");
        }

        await FlushAuditBacklogAsync().ConfigureAwait(false);

        // OT telemetry that arrived after the proposal can make its target an OT asset: re-read it for an approval.
        var recent = approve ? await _storage.GetRecentEntriesAsync(BlastRadiusSample, cancellationToken).ConfigureAwait(false) : null;
        string tenantId = (_storage as ILedgerStorageTargetProvider)?.CurrentTargetKey ?? TenantIds.Default;

        ContainmentProposalDto pending;
        ContainmentProposalDto proposal;
        lock (_lock)
        {
            if (!_proposals.TryGetValue(id, out var current))
            {
                throw new KeyNotFoundException($"Containment proposal '{id}' was not found.");
            }

            // Fail closed: an OT/ICS target is never approved, also when it became protected after the proposal. Only a
            // pending proposal changes state; an executed or interrupted one keeps its outcome (the decided check below).
            if (approve && current.Status == ContainmentStatuses.OtSafetyLocked)
            {
                throw new InvalidOperationException(OtActuationLock.HandoffNotice);
            }

            if (approve && current.Status == ContainmentStatuses.Pending && _otLock.Protects(current.Target, recent, tenantId))
            {
                _proposals[id] = current with { Status = ContainmentStatuses.OtSafetyLocked, Outcome = OtActuationLock.HandoffNotice };
                throw new InvalidOperationException(OtActuationLock.HandoffNotice);
            }

            if (current.Status != ContainmentStatuses.Pending)
            {
                throw new InvalidOperationException($"Containment proposal '{id}' was already decided ({current.Status}).");
            }

            // Claimed under the lock: a concurrent second decision sees it as decided.
            pending = current;
            proposal = current with
            {
                Status = approve ? ContainmentStatuses.ApprovedAwaitingExecutor : ContainmentStatuses.Rejected,
                DecidedBy = actor,
                DecidedAtUtc = _time.GetUtcNow(),
                Justification = reason
            };
            _proposals[id] = proposal;
        }

        // 1. The decision is durable before anything is dispatched. If the ledger refuses it, the claim is released so
        //    the operator can retry; nothing has been executed. Not bound to the request token.
        try
        {
            await _storage.AppendEntryAsync(AuditEntry(proposal, approve ? "CONTAINMENT.APPROVED" : "CONTAINMENT.REJECTED", "decision recorded"), CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            lock (_lock)
            {
                _proposals[id] = pending;
            }

            throw;
        }

        // 2. Execute (approval only). An interrupted execution may have partly run: it is marked for reconciliation,
        //    never re-executed automatically, and the proposal stays decided.
        if (approve)
        {
            if (_executor == null)
            {
                proposal = proposal with { Outcome = "Approved and recorded; no SOAR executor is configured, so the action was not executed." };
            }
            else
            {
                try
                {
                    var result = await _executor.ExecuteAsync(proposal, cancellationToken).ConfigureAwait(false);
                    proposal = proposal with
                    {
                        Status = result.Succeeded ? ContainmentStatuses.Executed : ContainmentStatuses.ExecutionFailed,
                        Outcome = LogText.Sanitize(result.Detail)
                    };
                }
                catch (OperationCanceledException)
                {
                    proposal = proposal with
                    {
                        Status = ContainmentStatuses.ExecutionInterrupted,
                        Outcome = "Execution was interrupted and may have partly run; reconcile with the SOAR backend before acting again."
                    };
                }
                catch (Exception ex)
                {
                    proposal = proposal with { Status = ContainmentStatuses.ExecutionFailed, Outcome = LogText.Sanitize($"Executor error: {ex.Message}") };
                }
            }
        }
        else
        {
            proposal = proposal with { Outcome = "Rejected; no action taken." };
        }

        lock (_lock)
        {
            _proposals[id] = proposal;
        }

        // 3. The outcome. If the ledger refuses it now, it is kept and written on the next decision (no re-execution).
        var outcome = AuditEntry(proposal, "CONTAINMENT.OUTCOME", proposal.Outcome ?? string.Empty);
        try
        {
            await _storage.AppendEntryAsync(outcome, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            lock (_lock)
            {
                _auditBacklog.Add(outcome);
            }
        }

        return proposal;
    }

    /// <summary>Outcome records the ledger refused earlier; retried before each decision.</summary>
    public int PendingAuditRecords
    {
        get
        {
            lock (_lock)
            {
                return _auditBacklog.Count;
            }
        }
    }

    private async Task FlushAuditBacklogAsync()
    {
        List<TumLogEntry> backlog;
        lock (_lock)
        {
            backlog = _auditBacklog.ToList();
            _auditBacklog.Clear();
        }

        for (int i = 0; i < backlog.Count; i++)
        {
            try
            {
                await _storage.AppendEntryAsync(backlog[i], CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                lock (_lock)
                {
                    _auditBacklog.InsertRange(0, backlog.Skip(i));
                }

                return;
            }
        }
    }

    private TumLogEntry AuditEntry(ContainmentProposalDto p, string eventName, string note) => new()
    {
        EventName = eventName,
        StandardAction = eventName,
        Category = LogCategory.AuditTrail,
        Severity = "Warning",
        ApplicationName = "TUM-SIEM-Containment",
        UserId = p.DecidedBy,
        TimestampUtc = _time.GetUtcNow(),
        PayloadSanitized =
            $"proposal={p.Id} action={p.Action} target={LogText.Sanitize(p.Target)} status={p.Status} " +
            $"digest={p.RecommendationDigest} analysisPromptSha256={p.AnalysisPromptSha256} " +
            $"justification=\"{p.Justification}\" note=\"{LogText.Sanitize(note)}\""
    };

    private static bool Touches(string action, string target, TumLogEntry e) => action switch
    {
        ContainmentActionKinds.IsolateHost => e.ApplicationName.Contains(target, StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(e.ClientIp, target, StringComparison.OrdinalIgnoreCase),
        ContainmentActionKinds.RevokeSession => string.Equals(e.UserId, target, StringComparison.OrdinalIgnoreCase),
        _ => string.Equals(e.ClientIp, target, StringComparison.OrdinalIgnoreCase) ||
             e.PayloadSanitized.Contains(target, StringComparison.OrdinalIgnoreCase)
    };

    private static string Sha256(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
}

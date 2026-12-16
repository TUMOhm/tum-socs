// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// SOAR containment playbooks. Alerts that match a playbook's trigger create a run; containment steps wait for an
/// analyst's justified approval unless the playbook opts out, and a run left waiting past its SLA is escalated once
/// through the alert channels. Isolate/revoke/block steps are performed by the automation behind the playbook's
/// webhook (EDR, IdP, firewall); every run, decision, step and escalation is written to the WORM ledger.
/// ponytail: playbooks persist to a JSON file; runs are in memory (capped) with the ledger as the durable record.
/// </summary>
public sealed class SoarPlaybookService : ISoarPlaybookService
{
    public const string HttpClientName = "soar-webhook";
    public const int MaxRuns = 2_000;
    public const int MinJustificationLength = 10;
    private static readonly Regex IdPattern = new("^[a-z0-9][a-z0-9-]{1,62}$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));
    /// <summary>
    /// The body posted to a playbook's automation webhook (camelCase on the wire). <see cref="DeliveryId"/> is the
    /// idempotency key (also in the Idempotency-Key header); <see cref="CallbackPath"/> is where the automation reports
    /// the outcome, signed like the webhook.
    /// </summary>
    internal sealed record WebhookPayload(string RunId, string PlaybookId, string Action, string Target, string? ApprovedBy, string Alert, string Severity,
        string DeliveryId, string CallbackPath);

    /// <summary>Headers of a signed webhook or callback: unix seconds, and "sha256=" + hex HMAC of "{timestamp}.{body}".</summary>
    public const string TimestampHeader = SoarHeaders.Timestamp;
    public const string SignatureHeader = SoarHeaders.Signature;
    public const string DeliveryHeader = SoarHeaders.Delivery;

    /// <summary>A callback whose timestamp is further than this from now is refused (replay window).</summary>
    public const int CallbackMaxAgeSeconds = 300;

    public const int MinSigningKeyLength = 32;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private static readonly JsonSerializerOptions WebhookJson = new(JsonSerializerDefaults.Web);

    private Dictionary<string, SoarPlaybookDto> _playbooks = new(StringComparer.Ordinal);   // replaced only after a successful save
    private readonly HashSet<string> _escalating = new(StringComparer.Ordinal);
    private readonly HashSet<string> _escalationDelivered = new(StringComparer.Ordinal);   // survives run-state restores
    private readonly Dictionary<string, SoarRunDto> _runs = new(StringComparer.Ordinal);
    private readonly object _lock = new();
    private readonly string _storePath;
    private readonly ITamperProofLogStorage _ledger;
    private readonly IHttpClientFactory _http;
    private readonly ILogger<SoarPlaybookService> _logger;
    private readonly TimeProvider _time;
    private readonly OtActuationLock _otLock;
    private readonly IAgentFleetService? _agentFleet;
    private readonly ITenantContext? _tenants;
    private IAlertDispatcher? _notifier;
    private readonly string? _signingKey;

    public SoarPlaybookService(ITamperProofLogStorage ledger, IHttpClientFactory http, IOptions<SiemServerOptions> options,
        ILogger<SoarPlaybookService> logger, TimeProvider? timeProvider = null, OtActuationLock? otLock = null,
        IAgentFleetService? agentFleet = null, ITenantContext? tenants = null)
    {
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
        _otLock = otLock ?? new OtActuationLock();
        _agentFleet = agentFleet;
        _tenants = tenants;
        var opts = options?.Value ?? new SiemServerOptions();
        _signingKey = string.IsNullOrWhiteSpace(opts.SoarWebhookSigningKey) ? null : opts.SoarWebhookSigningKey;
        if (_signingKey is { Length: < MinSigningKeyLength })
        {
            throw new ArgumentException($"Siem:SoarWebhookSigningKey must be at least {MinSigningKeyLength} characters.", nameof(options));
        }

        string dir = Path.IsPathRooted(opts.StorageDirectory) ? opts.StorageDirectory : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        Directory.CreateDirectory(dir);
        _storePath = Path.Combine(dir, "soar_playbooks.json");
        if (File.Exists(_storePath))
        {
            foreach (var p in AotJson.Deserialize<List<SoarPlaybookDto>>(File.ReadAllText(_storePath), Json) ?? [])
            {
                _playbooks[p.Id] = p;
            }
        }
    }

    /// <summary>The channels notify/escalation steps use (the dispatcher below the SOAR trigger, so SOAR alerts don't re-trigger).</summary>
    internal void AttachNotifier(IAlertDispatcher notifier) => _notifier = notifier;

    public IReadOnlyList<SoarPlaybookDto> GetPlaybooks()
    {
        lock (_lock)
        {
            return _playbooks.Values.OrderBy(p => p.Id, StringComparer.Ordinal).ToList();
        }
    }

    public SoarPlaybookDto UpsertPlaybook(SoarPlaybookDto playbook, string actor)
    {
        ArgumentNullException.ThrowIfNull(playbook);
        Validate(playbook);
        lock (_lock)
        {
            // Persist first; the live set changes only when the file commit succeeded.
            var candidate = new Dictionary<string, SoarPlaybookDto>(_playbooks, StringComparer.Ordinal) { [playbook.Id] = playbook };
            Save(candidate);
            _playbooks = candidate;
        }

        Audit("SOAR.PLAYBOOK_SAVED", actor, $"playbook={playbook.Id} enabled={playbook.Enabled} requiresApproval={playbook.RequiresApproval} steps={string.Join(",", playbook.Steps.Select(s => s.Action))}");
        return playbook;
    }

    public bool DeletePlaybook(string id, string actor)
    {
        bool removed;
        lock (_lock)
        {
            removed = _playbooks.ContainsKey(id);
            if (removed)
            {
                var candidate = new Dictionary<string, SoarPlaybookDto>(_playbooks, StringComparer.Ordinal);
                candidate.Remove(id);
                Save(candidate);
                _playbooks = candidate;
            }
        }

        if (removed)
        {
            Audit("SOAR.PLAYBOOK_DELETED", actor, $"playbook={id}");
        }

        return removed;
    }

    public IReadOnlyList<SoarRunDto> GetRuns(string? status = null)
    {
        string? callerTenant = _tenants != null ? TenantIds.Normalize(_tenants.TenantId) : null;
        bool filterTenant = callerTenant != null && callerTenant != TenantIds.Default;
        lock (_lock)
        {
            return _runs.Values
                .Where(r => (status == null || string.Equals(r.Status, status, StringComparison.OrdinalIgnoreCase)) &&
                            (!filterTenant || string.Equals(TenantIds.Normalize(r.TenantId), callerTenant, StringComparison.OrdinalIgnoreCase)))
                .OrderByDescending(r => r.CreatedAtUtc).ToList();
        }
    }

    /// <summary>Creates a run for every enabled playbook the alert triggers; auto-runs those that don't require approval.</summary>
    public async Task OnAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        if (alert.StandardAction.StartsWith("SOAR_", StringComparison.OrdinalIgnoreCase))
        {
            return;   // SOAR's own notifications never trigger playbooks
        }

        List<SoarPlaybookDto> matching;
        lock (_lock)
        {
            matching = _playbooks.Values.Where(p => p.Enabled && Matches(p.Trigger, alert)).ToList();
        }

        string originatingTenant = (_ledger as ILedgerStorageTargetProvider)?.CurrentTargetKey ?? TenantIds.Default;
        foreach (var playbook in matching)
        {
            DateTimeOffset now = _time.GetUtcNow();
            var run = new SoarRunDto
            {
                Id = Guid.NewGuid().ToString("N"),
                PlaybookId = playbook.Id,
                PlaybookName = playbook.Name,
                AlertTitle = LogText.Sanitize(alert.Title),
                AlertSeverity = alert.SeverityBand.ToString(),
                ClientIp = alert.ClientIp,
                UserId = alert.LogEntry?.UserId,
                Host = ResolveIsolationHost(alert.LogEntry, originatingTenant),
                TenantId = originatingTenant,
                Definition = playbook,
                DefinitionSha256 = DefinitionDigest(playbook),
                Status = playbook.RequiresApproval ? SoarRunStatuses.AwaitingApproval : SoarRunStatuses.Running,
                CreatedAtUtc = now,
                SlaDueUtc = now.AddMinutes(playbook.SlaMinutes)
            };
            bool admitted;
            lock (_lock)
            {
                if (_runs.Count >= MaxRuns)
                {
                    // Only finished runs may be evicted; awaiting and running ones are live work.
                    foreach (var old in _runs.Values.Where(r => r.Status is SoarRunStatuses.Completed or SoarRunStatuses.Failed or SoarRunStatuses.Rejected)
                                 .OrderBy(r => r.CreatedAtUtc).Take(MaxRuns / 10).Select(r => r.Id).ToList())
                    {
                        _runs.Remove(old);
                        _escalationDelivered.Remove(old);   // markers live only as long as their run
                    }
                }

                admitted = _runs.Count < MaxRuns;
                if (admitted)
                {
                    _runs[run.Id] = run;
                }
            }

            if (!admitted)
            {
                // Bounded admission: the backlog of live runs is full. The alert itself was already delivered.
                Audit("SOAR.RUN_DROPPED", null, $"playbook={playbook.Id} alert=\"{run.AlertTitle}\" reason=run backlog full ({MaxRuns} live runs)");
                continue;
            }

            Audit("SOAR.RUN_CREATED", null, $"run={run.Id} playbook={playbook.Id} definitionSha256={run.DefinitionSha256} alert=\"{run.AlertTitle}\" status={run.Status}");
            if (!playbook.RequiresApproval)
            {
                await ExecuteAsync(run, playbook, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    public Task<SoarRunDto> ApproveAsync(string runId, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(runId, actor, justification, approve: true, cancellationToken);

    public Task<SoarRunDto> RejectAsync(string runId, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(runId, actor, justification, approve: false, cancellationToken);

    private async Task<SoarRunDto> DecideAsync(string runId, string actor, string justification, bool approve, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            throw new ArgumentException("An authenticated operator is required.");
        }

        string reason = LogText.Sanitize(justification?.Trim());
        if (reason.Length < MinJustificationLength)
        {
            throw new ArgumentException($"A justification of at least {MinJustificationLength} characters is required.");
        }

        SoarRunDto run;
        SoarRunDto previous;
        lock (_lock)
        {
            if (!_runs.TryGetValue(runId, out var current))
            {
                throw new KeyNotFoundException($"SOAR run '{runId}' was not found.");
            }

            if (_tenants != null)
            {
                string callerTenant = TenantIds.Normalize(_tenants.TenantId);
                string runTenant = TenantIds.Normalize(current.TenantId);
                if (callerTenant != TenantIds.Default &&
                    !string.Equals(callerTenant, runTenant, StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException($"SOAR run '{runId}' belongs to another tenant.");
                }
            }

            if (current.Status != SoarRunStatuses.AwaitingApproval)
            {
                throw new InvalidOperationException($"SOAR run '{runId}' is not awaiting approval ({current.Status}).");
            }

            previous = current;
            run = current with
            {
                Status = approve ? SoarRunStatuses.Running : SoarRunStatuses.Rejected,
                DecidedBy = actor,
                Justification = reason
            };
            _runs[runId] = run;
        }

        // The decision is durable before any step runs. If the ledger refuses it, the run goes back to awaiting approval
        // (nothing executed) so the decision can be retried; a retry after an uncertain write records the attempt again.
        try
        {
            await _ledger.AppendEntryAsync(AuditEntry(approve ? "SOAR.APPROVED" : "SOAR.REJECTED", actor,
                $"run={run.Id} playbook={run.PlaybookId} definitionSha256={run.DefinitionSha256} justification=\"{reason}\""), CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            lock (_lock)
            {
                _runs[runId] = previous with { Escalated = previous.Escalated || _escalationDelivered.Contains(runId) };
            }

            throw;
        }

        // Executes the definition the alert triggered and the approver saw, not whatever the playbook says now.
        return approve ? await ExecuteAsync(run, run.Definition, cancellationToken).ConfigureAwait(false) : run;
    }

    private async Task<SoarRunDto> ExecuteAsync(SoarRunDto run, SoarPlaybookDto playbook, CancellationToken cancellationToken)
    {
        var results = new List<SoarStepResultDto>();
        string tenantId = string.IsNullOrWhiteSpace(run.TenantId) ? TenantIds.Default : run.TenantId;

        for (int stepIndex = 0; stepIndex < playbook.Steps.Count; stepIndex++)
        {
            var step = playbook.Steps[stepIndex];
            // isolate-host always acts on the agent host, whatever target the step names.
            string? target = step.Action == SoarActionKinds.IsolateHost ? run.Host : step.Target switch
            {
                SoarTargets.User => run.UserId,
                SoarTargets.Host => run.Host,
                _ => run.ClientIp
            };
            SoarStepResultDto result;
            if (string.IsNullOrWhiteSpace(target))
            {
                result = new SoarStepResultDto { Action = step.Action, Target = step.Target, Succeeded = false, Detail = $"The alert has no {step.Target} to act on." };
            }
            else if (step.Action == SoarActionKinds.Notify)
            {
                int delivered = _notifier == null ? 0 : await _notifier.DispatchAlertAsync(new AlertNotification
                {
                    Title = $"SOAR {playbook.Name}: {run.AlertTitle}",
                    Description = $"Playbook {playbook.Id} run {run.Id} for {target}.",
                    SeverityBand = RiskSeverityBand.High,
                    ClientIp = run.ClientIp ?? "0.0.0.0",
                    StandardAction = "SOAR_NOTIFY"
                }, cancellationToken).ConfigureAwait(false);
                result = new SoarStepResultDto { Action = step.Action, Target = target, Succeeded = delivered > 0, Detail = $"Delivered to {delivered} channel(s)." };
            }
            else
            {
                ITamperProofLogStorage? targetLedger = null;
                IReadOnlyList<TumLogEntry> recent;
                try
                {
                    targetLedger = (_ledger as ILedgerStorageTargetProvider)?.ResolveStorageForTarget(tenantId) ?? _ledger;
                    recent = await targetLedger.GetRecentEntriesAsync(250, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    string detail = ex is OperationCanceledException
                        ? "OT safety verification cancelled; containment aborted."
                        : $"OT safety verification failed closed: {LogText.Sanitize(ex.Message)}";
                    result = new SoarStepResultDto { Action = step.Action, Target = target, Succeeded = false, Detail = detail };
                    results.Add(result);
                    AuditToLedger(targetLedger ?? _ledger, "SOAR.OT_SAFETY_FAILED", run.DecidedBy, $"run={run.Id} tenant={tenantId} action={step.Action} target={LogText.Sanitize(target)} detail=\"{detail}\"");
                    break;
                }

                if (_otLock.Protects(target, recent, tenantId))
                {
                    result = new SoarStepResultDto { Action = step.Action, Target = target, Succeeded = false, Detail = OtActuationLock.HandoffNotice };
                    results.Add(result);
                    AuditToLedger(targetLedger, "SOAR.OT_SAFETY_LOCKED", run.DecidedBy, $"run={run.Id} tenant={tenantId} action={step.Action} target={LogText.Sanitize(target)} detail=\"{OtActuationLock.HandoffNotice}\"");
                    break;
                }

                result = await CallWebhookAsync(playbook, run, stepIndex, step.Action, target, cancellationToken).ConfigureAwait(false);
            }

            results.Add(result);
            Audit("SOAR.STEP", run.DecidedBy, $"run={run.Id} definitionSha256={run.DefinitionSha256} action={result.Action} target={LogText.Sanitize(result.Target)} ok={result.Succeeded} detail=\"{LogText.Sanitize(result.Detail)}\"");
            if (!result.Succeeded)
            {
                break;   // containment is ordered: a failed step stops the rest
            }
        }

        lock (_lock)
        {
            // Keep an escalation delivered while the steps ran (the stored record may be newer than this copy).
            bool escalated = run.Escalated || _escalationDelivered.Contains(run.Id) || (_runs.TryGetValue(run.Id, out var stored) && stored.Escalated);
            run = run with { Results = results, Status = results.All(r => r.Succeeded) ? SoarRunStatuses.Completed : SoarRunStatuses.Failed, Escalated = escalated };
            _runs[run.Id] = run;
        }

        return run;
    }

    /// <summary>"sha256=" + lowercase hex HMAC-SHA256 of "{timestamp}.{body}" under <paramref name="key"/>.</summary>
    public static string Sign(string key, long timestamp, string body)
        => "sha256=" + Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes($"{timestamp}.{body}"))).ToLowerInvariant();

    private async Task<SoarStepResultDto> CallWebhookAsync(SoarPlaybookDto playbook, SoarRunDto run, int stepIndex, string action, string target, CancellationToken cancellationToken)
    {
        // Same key for every attempt of this step, so the automation can drop a repeat (Idempotency-Key).
        string deliveryId = $"{run.Id}.{stepIndex}";
        if (string.IsNullOrWhiteSpace(playbook.WebhookUrl))
        {
            return new SoarStepResultDto { Action = action, Target = target, DeliveryId = deliveryId, Detail = "No automation webhook is configured for this playbook." };
        }

        try
        {
            var payload = new WebhookPayload(run.Id, playbook.Id, action, target, run.DecidedBy, run.AlertTitle, run.AlertSeverity,
                deliveryId, $"/api/soar/runs/{run.Id}/callback");
            string body = AotJson.Serialize(payload, WebhookJson);
            using var request = new HttpRequestMessage(HttpMethod.Post, playbook.WebhookUrl)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
            request.Headers.TryAddWithoutValidation("Idempotency-Key", deliveryId);
            request.Headers.TryAddWithoutValidation(DeliveryHeader, deliveryId);
            if (_signingKey != null)
            {
                long timestamp = _time.GetUtcNow().ToUnixTimeSeconds();
                request.Headers.TryAddWithoutValidation(TimestampHeader, timestamp.ToString(CultureInfo.InvariantCulture));
                request.Headers.TryAddWithoutValidation(SignatureHeader, Sign(_signingKey, timestamp, body));
            }

            using var response = await _http.CreateClient(HttpClientName).SendAsync(request, cancellationToken).ConfigureAwait(false);
            return new SoarStepResultDto
            {
                Action = action,
                Target = target,
                DeliveryId = deliveryId,
                Succeeded = response.IsSuccessStatusCode,
                Detail = $"Automation answered HTTP {(int)response.StatusCode}."
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            _logger.LogWarning(ex, "SOAR webhook for playbook {Playbook} failed.", LogText.Sanitize(playbook.Id));
            return new SoarStepResultDto { Action = action, Target = target, DeliveryId = deliveryId, Detail = $"Automation unreachable: {LogText.Sanitize(ex.Message)}" };
        }
    }

    public async Task<SoarRunDto> RecordCallbackAsync(string runId, string? timestamp, string? signature, string body, CancellationToken cancellationToken = default)
    {
        if (_signingKey == null)
        {
            throw new UnauthorizedAccessException("SOAR callbacks need Siem:SoarWebhookSigningKey; none is configured.");
        }

        if (!long.TryParse(timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out long ts) ||
            Math.Abs(_time.GetUtcNow().ToUnixTimeSeconds() - ts) > CallbackMaxAgeSeconds)
        {
            throw new UnauthorizedAccessException($"Missing or stale {TimestampHeader} (allowed skew {CallbackMaxAgeSeconds} s).");
        }

        byte[] expected = Encoding.ASCII.GetBytes(Sign(_signingKey, ts, body ?? string.Empty));
        if (signature == null || !CryptographicOperations.FixedTimeEquals(expected, Encoding.ASCII.GetBytes(signature.Trim())))
        {
            throw new UnauthorizedAccessException($"Invalid {SignatureHeader}.");
        }

        SoarCallbackRequest? report;
        try
        {
            report = AotJson.Deserialize<SoarCallbackRequest>(body ?? string.Empty, WebhookJson);
        }
        catch (JsonException ex)
        {
            throw new ArgumentException("The callback body is not valid JSON.", ex);
        }

        if (report?.DeliveryId is not { Length: > 0 } deliveryId || report.Status is not ("succeeded" or "failed"))
        {
            throw new ArgumentException("A callback needs deliveryId and status (succeeded or failed).");
        }

        string status = report.Status;
        string detail = LogText.Sanitize((report.Detail ?? string.Empty).Trim());
        if (detail.Length > 500)
        {
            detail = detail[..500];
        }

        lock (_lock)
        {
            var step = FindDelivery(runId, deliveryId, out var run);
            if (step.CallbackStatus == status)
            {
                return run;   // a redelivered report: already recorded, nothing to do
            }

            if (step.CallbackStatus != null)
            {
                throw new InvalidOperationException($"Delivery '{deliveryId}' already reported {step.CallbackStatus}.");
            }
        }

        // Durable before it changes the run, like every other SOAR decision.
        await _ledger.AppendEntryAsync(AuditEntry("SOAR.CALLBACK", "automation",
            $"run={LogText.Sanitize(runId)} delivery={LogText.Sanitize(deliveryId)} status={status} detail=\"{detail}\""), CancellationToken.None).ConfigureAwait(false);

        lock (_lock)
        {
            var step = FindDelivery(runId, deliveryId, out var current);
            if (step.CallbackStatus != null)
            {
                return step.CallbackStatus == status ? current : throw new InvalidOperationException($"Delivery '{deliveryId}' already reported {step.CallbackStatus}.");
            }

            var results = current.Results.Select(r => r.DeliveryId == deliveryId
                ? r with { CallbackStatus = status, CallbackDetail = detail, Succeeded = status == "succeeded" }
                : r).ToList();
            bool finished = current.Status is SoarRunStatuses.Completed or SoarRunStatuses.Failed;
            var updated = current with
            {
                Results = results,
                Status = finished ? (results.All(r => r.Succeeded) ? SoarRunStatuses.Completed : SoarRunStatuses.Failed) : current.Status
            };
            _runs[runId] = updated;
            return updated;
        }
    }

    /// <summary>The run's step for a delivery id. Caller holds <see cref="_lock"/>.</summary>
    private SoarStepResultDto FindDelivery(string runId, string deliveryId, out SoarRunDto run)
    {
        if (!_runs.TryGetValue(runId, out run!))
        {
            throw new KeyNotFoundException($"SOAR run '{runId}' was not found.");
        }

        return run.Results.FirstOrDefault(r => r.DeliveryId == deliveryId)
            ?? throw new KeyNotFoundException($"SOAR run '{runId}' has no delivery '{deliveryId}'.");
    }

    /// <summary>Escalates runs still awaiting approval past their SLA, once each; returns how many were escalated.</summary>
    public async Task<int> EscalateOverdueAsync(CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _time.GetUtcNow();
        List<SoarRunDto> overdue;
        lock (_lock)
        {
            overdue = _runs.Values.Where(r => r.Status == SoarRunStatuses.AwaitingApproval && !r.Escalated && now > r.SlaDueUtc && !_escalating.Contains(r.Id) && !_escalationDelivered.Contains(r.Id)).ToList();
            _escalating.UnionWith(overdue.Select(r => r.Id));   // in flight: a concurrent check won't send it twice
        }

        int escalated = 0;
        foreach (var r in overdue)
        {
            int delivered = 0;
            try
            {
                if (_notifier != null)
                {
                    delivered = await _notifier.DispatchAlertAsync(new AlertNotification
                    {
                    Title = $"SOAR approval overdue: {r.PlaybookName}",
                    Description = $"Run {r.Id} for '{r.AlertTitle}' has waited past its {r.SlaDueUtc:u} approval deadline.",
                    SeverityBand = RiskSeverityBand.Critical,
                    ClientIp = r.ClientIp ?? "0.0.0.0",
                        StandardAction = "SOAR_SLA_ESCALATION:" + r.Id   // per run, so the storm shield never folds escalations together
                    }, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "SOAR escalation for run {Run} failed; it stays eligible.", r.Id);
            }
            finally
            {
                lock (_lock)
                {
                    _escalating.Remove(r.Id);
                    // Marked only once a channel took it; otherwise the next check tries again.
                    if (delivered > 0)
                    {
                        // Recorded whatever state the run is in now, so a restore after a failed decision keeps it.
                        if (_runs.TryGetValue(r.Id, out var current))   // an evicted run gets no marker
                        {
                            _escalationDelivered.Add(r.Id);
                            _runs[r.Id] = current with { Escalated = true };
                        }
                    }
                }
            }

            if (delivered > 0)
            {
                escalated++;
                Audit("SOAR.ESCALATED", null, $"run={r.Id} playbook={r.PlaybookId} slaDue={r.SlaDueUtc:O}");
            }
        }

        return escalated;
    }

    private static bool Matches(SoarTriggerDto trigger, AlertNotification alert)
    {
        if (trigger.RuleIds.Count > 0 && !alert.MatchedRules.Any(m => trigger.RuleIds.Contains(m.RuleId, StringComparer.OrdinalIgnoreCase)))
        {
            return false;
        }

        if (trigger.StandardActions.Count > 0 && !trigger.StandardActions.Contains(alert.StandardAction, StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        return string.IsNullOrWhiteSpace(trigger.MinSeverity) ||
               (Enum.TryParse<RiskSeverityBand>(trigger.MinSeverity, true, out var min) && alert.SeverityBand >= min);
    }

    private static void Validate(SoarPlaybookDto p)
    {
        if (!IdPattern.IsMatch(p.Id ?? string.Empty))
        {
            throw new ArgumentException("Playbook id must be 2-63 lowercase letters, digits or dashes.");
        }

        if (string.IsNullOrWhiteSpace(p.Name) || p.Name.Length > 120)
        {
            throw new ArgumentException("Playbook name is required (max 120 characters).");
        }

        if (p.Trigger.RuleIds.Count == 0 && p.Trigger.StandardActions.Count == 0 && string.IsNullOrWhiteSpace(p.Trigger.MinSeverity))
        {
            throw new ArgumentException("A trigger needs at least one criterion (rule ids, standard actions or minimum severity).");
        }

        if (!string.IsNullOrWhiteSpace(p.Trigger.MinSeverity) && !Enum.TryParse<RiskSeverityBand>(p.Trigger.MinSeverity, true, out _))
        {
            throw new ArgumentException($"Unknown severity '{p.Trigger.MinSeverity}'.");
        }

        if (p.Steps.Any(s => s.Action == SoarActionKinds.IsolateHost && s.Target != SoarTargets.Host))
        {
            throw new ArgumentException("An isolate-host step must target the host.");
        }

        if (p.Steps.Count is 0 or > 10 || p.Steps.Any(s => !SoarActionKinds.All.Contains(s.Action) || !SoarTargets.All.Contains(s.Target)))
        {
            throw new ArgumentException($"1-10 steps with actions {string.Join("/", SoarActionKinds.All)} and targets {string.Join("/", SoarTargets.All)} are required.");
        }

        if (p.SlaMinutes is < 1 or > 1440)
        {
            throw new ArgumentException("SLA must be 1-1440 minutes.");
        }

        bool needsWebhook = p.Steps.Any(s => s.Action != SoarActionKinds.Notify);
        if (needsWebhook)
        {
            if (!Uri.TryCreate(p.WebhookUrl, UriKind.Absolute, out var uri) ||
                !(uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)) ||
                OutboundHttpSecurity.IsBlockedMetadataOrLinkLocalHost(uri.Host))
            {
                throw new ArgumentException("Containment steps need an https webhook URL (http only on loopback; metadata/link-local hosts are forbidden).");
            }
        }

        if (!p.RequiresApproval && needsWebhook)
        {
            throw new ArgumentException("Playbooks with isolate/revoke/block steps must require analyst approval.");
        }
    }

    private string? ResolveIsolationHost(TumLogEntry? entry, string originatingTenant)
    {
        if (entry?.AuthenticatedAgentId is not { Length: > 0 } agentId)
        {
            return null;
        }

        if (_agentFleet != null)
        {
            var enrolled = _agentFleet.GetEnrolledAgent(agentId, originatingTenant);
            return string.IsNullOrWhiteSpace(enrolled?.Hostname) ? null : enrolled.Hostname.Trim();
        }

        return HostOf(entry);
    }

    /// <summary>
    /// Host identity for isolate-host: only an agent-sourced entry ("agent:{hostname}") names a host. Other sources put
    /// a process or provider name there (sshd, nginx, syslog), which must never become an isolation target.
    /// </summary>
    public static string? HostOf(TumLogEntry? entry)
        => entry?.ApplicationName is { } app && app.StartsWith("agent:", StringComparison.OrdinalIgnoreCase) && app.Length > 6 ? app[6..] : null;

    private static string DefinitionDigest(SoarPlaybookDto p)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(AotJson.Serialize(p, Json)))).ToLowerInvariant();

    private void Save(Dictionary<string, SoarPlaybookDto> playbooks)
    {
        string tmp = _storePath + ".tmp";
        File.WriteAllText(tmp, AotJson.Serialize(playbooks.Values.ToList(), Json));
        File.Move(tmp, _storePath, overwrite: true);
    }

    private TumLogEntry AuditEntry(string eventName, string? actor, string payload) => new()
    {
        EventName = eventName,
        StandardAction = eventName,
        Category = LogCategory.AuditTrail,
        Severity = "Warning",
        ApplicationName = "TUM-SIEM-SOAR",
        UserId = actor,
        TimestampUtc = _time.GetUtcNow(),
        PayloadSanitized = payload
    };

    private void Audit(string eventName, string? actor, string payload)
        => AuditToLedger(_ledger, eventName, actor, payload);

    private void AuditToLedger(ITamperProofLogStorage ledger, string eventName, string? actor, string payload)
    {
        try
        {
            ledger.AppendEntryAsync(AuditEntry(eventName, actor, payload), CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "SOAR audit record {Event} could not be written.", eventName);
        }
    }
}

/// <summary>Passes every alert on, then lets matching SOAR playbooks react to it.</summary>
public sealed class SoarTriggerDispatcher : IAlertDispatcher
{
    private readonly IAlertDispatcher _inner;
    private readonly SoarPlaybookService _soar;
    private readonly ILogger _logger;

    public SoarTriggerDispatcher(IAlertDispatcher inner, SoarPlaybookService soar, ILogger<SoarTriggerDispatcher> logger)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _soar = soar ?? throw new ArgumentNullException(nameof(soar));
        _logger = logger;
        soar.AttachNotifier(inner);
    }

    public void RegisterChannel(AlertChannelConfig channel) => _inner.RegisterChannel(channel);

    public async Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        int delivered = await _inner.DispatchAlertAsync(alert, cancellationToken).ConfigureAwait(false);
        try
        {
            await _soar.OnAlertAsync(alert, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "SOAR trigger evaluation failed for alert {AlertId}.", LogText.Sanitize(alert.AlertId));
        }

        return delivered;
    }

    public void Dispose() => _inner.Dispose();

    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}

/// <summary>Checks SOAR approval SLAs every 30 s.</summary>
public sealed class SoarSlaMonitor : BackgroundService
{
    private readonly SoarPlaybookService _soar;
    private readonly ILogger<SoarSlaMonitor> _logger;

    public SoarSlaMonitor(SoarPlaybookService soar, ILogger<SoarSlaMonitor> logger)
    {
        _soar = soar;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    await _soar.EscalateOverdueAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "SOAR SLA check failed; retrying at the next tick.");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }
}

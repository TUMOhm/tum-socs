# Incident Management (`IMPLEMENTED` Base / `PLANNED` SOAR)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`IncidentsController.cs`](../../Tum.Siem.Server/Controllers/IncidentsController.cs), [`IncidentManagementService.cs`](../../Tum.Siem.Infrastructure/Operations/IncidentManagementService.cs)

---

## 1. Incident Case Lifecycle (`IMPLEMENTED`)

Operators create and triage security incident cases persisted atomically in `{StorageDirectory}/incidents.json` or PostgreSQL (`IControlPlaneStore`):

```mermaid
stateDiagram-v2
    [*] --> open
    open --> investigating: Status updated to investigating
    investigating --> contained: Status updated to contained
    investigating --> false_positive: Dismissed as benign
    contained --> resolved: Remediation verified
    open --> resolved: Direct resolution
    open --> false_positive: False positive confirmed
```

> **Note:** Updating `AssignedTo`, `Severity`, or triage `Notes` without supplying a new `Status` preserves the current incident status (an `open` incident stays `open` when assigned); any valid transition among `open`, `investigating`, `contained`, `resolved`, and `false_positive` is accepted.

Supported status filters validated fail-closed via `IncidentTaxonomy.TryNormalizeStatus`:
- `open`, `investigating`, `contained`, `resolved`, `false_positive`

---

## 2. Capabilities & Permissions

| Operation | Route (`api/incidents`) | Required Policy | Details |
| :--- | :--- | :--- | :--- |
| **List / Filter Incidents** | `GET /api/incidents?status=...` | `incidents:read` | Filters by status; invalid statuses return `400 Bad Request`. |
| **Create Incident** | `POST /api/incidents` | `incidents:write` | Links severity, description, source IP, `RelatedLogIds`, and `MitreTechniques`. |
| **Update / Assign / Append Note** | `PATCH /api/incidents/{incidentId}` | `incidents:write` | Updates status, assignee, severity, or appends triage notes (`IncidentNoteDto`) with `TimeProvider` timestamps. |
| **Thai Notification Draft** | `GET /api/incidents/{incidentId}/notification-draft?form=pdpa\|csa` | `incidents:read` | Pre-filled draft for the PDPC Office (PDPA s.37(4); `NotifyByUtc` is an estimate, 72 h from case opening: if the organization knew of the breach earlier, the deadline runs from that earlier time) or the regulator/NCSA (Cybersecurity Act, proposed s.60 level from severity), plus the fields the organization must complete. Never submitted by the SIEM; not legal advice. |
| **Delete Incident** | `DELETE /api/incidents/{incidentId}` | `incidents:delete` | Administrator-only deletion. |

---

### SLA breach alerts and notification delivery (`IMPLEMENTED`)

A breached SLA target is recorded once in the WORM ledger and then sent through the tenant's alert channels (`IncidentSlaChannelNotifier` over `ExternalNotificationService`). Both steps are retried until they succeed; the contract below is enforced in code (`NotificationRetryPolicy`) and covered by `NotificationRetryContractTests`.

**Retry contract (one alert to one channel):**

| Aspect | Behavior |
| :--- | :--- |
| Attempts | `Notification:MaxRetries` is the **total** number of attempts, first try included, clamped to 1-5 (a value outside the range is clamped, not rejected) |
| Retried | HTTP 429 and 5xx; an attempt that times out (`Notification:TimeoutSeconds`, clamped to 1-60 s); a transport failure; temporary SMTP statuses (service unavailable, mailbox busy, insufficient storage, local error, general failure), resending only the recipients that failed temporarily |
| Not retried | a destination refused by the SSRF or HTTPS checks; an incomplete SMTP configuration; any other HTTP status (4xx including 408, and 3xx); a permanent SMTP status; cancellation by the caller |
| Backoff | the wait before attempt n+1 is `Notification:InitialBackoffMs` (clamped to 0-10000) doubled n-1 times, no jitter, no wait after the last attempt: at most 10 s, 20 s, 40 s, 80 s. `Retry-After` is not honored |
| Idempotency | every HTTP attempt carries `Idempotency-Key: {alertId}.{channelId}` (signed or not), the same on every attempt and on every later redelivery of the same alert to the same channel, so a receiver can drop a repeat; `X-Tum-Delivery` is the per-delivery audit id. Email has no such key: it is at-least-once |
| Exhausted | the channel is reported failed and audited (`NOTIFICATION_DELIVERY`); the caller decides whether to try later |

**Per-channel delivery state.** The breach alert is delivered only when every eligible channel has accepted it. A retry (after a five-minute pause) goes only to the channels that have not accepted it yet, so one channel succeeding neither hides another one failing nor makes the retry resend to it. A channel deleted or disabled in the meantime is no longer owed the alert. A channel that keeps failing is retried every five minutes until it is fixed or removed.

**Replicas and restarts (operator implications).**

- Shared in the PostgreSQL store (`security_incidents`): the claim that keeps replicas from double-emitting, and the escalated / notified marks. A replica that loses the claim, or is about to retry a notification, first reads the stored marks, so it takes over what another replica finished and does not send for a case another replica deleted.
- Held in each process only: which channels have already accepted an alert, the five-minute retry timer, the breach details of a breach whose notification is still pending, and the incident list snapshot (loaded once; cases created by another replica appear after a restart). After a restart, or when another replica takes over a breach whose notification is only partly delivered, the record of accepting channels is empty: a channel that already accepted the alert may receive it once more. HTTP receivers can drop it by its `Idempotency-Key`; email recipients may see a duplicate. A breach whose notification is still pending across a restart is described from the current SLA policy again (its recorded details are not persisted), so a policy change between the failed send and the retry can change its wording.
- Not stored in PostgreSQL on purpose: no schema change was made for the accepting-channel record. Running more than one replica therefore gives exactly-once recording and at-least-once delivery, not exactly-once delivery.

**Ledger record after a notification.** A notification can succeed while the ledger append fails, so the stored "notified" mark does not prove the escalation was recorded. A case that is notified but not escalated stays owed its ledger record: it is a retry candidate on every scan (also after a restart, and whatever the case looks like now), and a replica that learns of notification-only progress from the shared store keeps that record pending instead of dropping it. The retry only writes the ledger entry (found again by its deterministic id if it was sealed meanwhile); it never sends the alert again. Covered by `IncidentCaseWorkflowTests`; the PostgreSQL read and the `resolved_by` widening run against a real server in the `PostgresIntegration` tests (CI job), not in the default suite.

**Decided limits (not implemented; each needs a REST, RBAC, schema or ledger-interface change).**

- *No-owner filter.* `GET /api/incidents?assignee=unassigned` means "no owner", so a local user literally named `unassigned` cannot be listed by exact name. A separate no-owner parameter would not remove the ambiguity of the existing value, and changing the meaning of `assignee=unassigned` would break existing callers, so the contract is kept and the reserved word is the documented limit.
- *Ledger lookup for breaches.* Recording a new breach reads the sealed ledger entries again to learn whether another writer sealed it, so a large batch of new breaches on a very large ledger costs one verified read per new breach. A tenant-scoped lookup or incremental index needs a new method on the ledger storage interface of the `Tum.Log` SDK, which is a public contract; it is deferred.
- *Breach details.* The breach kinds and due times of a breach whose notification is still pending live in memory. After a restart the retry describes the breach from the current SLA policy, so a policy change in between can change the reason text. Persisting them needs new `security_incidents` columns in every schema script; deferred (the sealed ledger record carries the original text for audit).
- *Reading the SLA policy.* `GET /api/incidents/sla-config` requires `settings:read`, the update requires `settings:manage`. A custom user with `settings:manage` but without `settings:read` can save the policy but cannot open the editor. An either-permission policy plus the console visibility checks is an RBAC change that is deferred; built-in administrators hold both permissions.
- *Unreadable incident store in self-monitoring.* While the incident list cannot be read at start-up, a silence condition that has an open case from before the restart is treated as having none until the next successful read, and a new-episode alert may be dispatched again. A distinct "unknown" condition status (and deduplication across restarts) changes the snapshot contract and is deferred.

## 3. SOAR Containment Playbooks (`IMPLEMENTED`; multi-tenant case isolation and a playbook editor UI `PLANNED`)

`SoarPlaybookService` runs containment playbooks against live alerts (every alert passes through `SoarTriggerDispatcher` after the alert-storm shield):

| Part | Behavior |
| :--- | :--- |
| Trigger | Sigma rule ids (correlation rules included), alert standard actions (e.g. `IDENTITY_RBA`, `BEHAVIORAL_LOTL_INTENT_CHAIN`) and/or a minimum severity; all set criteria must match. SOAR's own notifications never trigger. |
| Steps | ordered `block-ip`, `revoke-sessions`, `isolate-host` (performed by the automation behind the playbook's https webhook: firewall, IdP, EDR) and `notify` (alert channels); targets are the alert's client IP, user, or host (the host only from an agent-sourced alert, `agent:{hostname}`; otherwise the step fails rather than acting on a process name); a failed step stops the rest |
| Definition | a run snapshots the playbook definition (with its SHA-256) when the alert triggers it; approval executes that snapshot, never a later edit, and the digest is in the run, decision and step audit entries |
| Approval | containment steps always wait for an `incidents:write` operator with a justification (a playbook with isolate/revoke/block steps cannot opt out); notify-only playbooks may run immediately |
| SLA | a run still awaiting approval past `SlaMinutes` is escalated once as a Critical `SOAR_SLA_ESCALATION` alert (checked every 30 s) and stays approvable |
| Audit | playbook changes, runs, decisions (written before any step runs), steps and escalations are WORM entries (`SOAR.*`) |

API: `GET /api/soar/playbooks` (`alerts:read`), `PUT|DELETE /api/soar/playbooks/{id}` (`alerts:manage`), `GET /api/soar/runs`, `POST /api/soar/runs/{id}/approve|reject` (`incidents:write`, `{ "justification": "..." }`). Playbooks persist to `soar_playbooks.json` (a change goes live only after the file is written); runs are kept in memory, at most 2,000 live runs (only finished runs are evicted; when the backlog is full new runs are dropped and audited as `SOAR.RUN_DROPPED`), with the ledger as the durable record. A refused decision record puts the run back to awaiting approval; an escalation counts only once a channel accepted it. Webhooks go through the SSRF-hardened client (https only, http on loopback).

### Signed webhooks, idempotency and callbacks (`IMPLEMENTED`; n8n community node `IMPLEMENTED`)

Approval, the OT actuation lock and the WORM audit stay inside TUM-OpenSIEM; the action itself runs in your automation (n8n, a SOAR, a script). With `Siem:SoarWebhookSigningKey` set (32+ characters, from a secret store), every webhook carries:

| Header | Value |
| :--- | :--- |
| `X-Tum-Timestamp` | Unix seconds when it was sent |
| `X-Tum-Signature` | `sha256=` + lowercase hex HMAC-SHA256 of `{timestamp}.{raw body}` |
| `Idempotency-Key`, `X-Tum-Delivery` | `{runId}.{stepIndex}`, the same on every attempt of that step: drop a repeat |

The body adds `deliveryId` and `callbackPath` (`/api/soar/runs/{runId}/callback`). Without a key, webhooks are sent unsigned (still with the idempotency key) and callbacks are refused.

The automation reports the outcome with `POST {callbackPath}`, body `{"deliveryId":"…","status":"succeeded|failed","detail":"…"}`, signed the same way. No user token is needed: the server checks the signature (constant-time) and that the timestamp is within 300 s, writes a `SOAR.CALLBACK` WORM entry, then records it on the step; a reported failure turns a finished run to `failed`. A redelivered identical report changes nothing; a contradicting one is refused (409). Answers: 401 bad/missing signature or stale timestamp, 404 unknown run or delivery, 400 malformed body.

**n8n nodes:** [`integrations/n8n-nodes-tum-opensiem`](../../integrations/n8n-nodes-tum-opensiem/README.md) ships a **TUM-OpenSIEM Trigger** (verifies the signature and timestamp, `401` otherwise) and a **Report Outcome** node (signed callback, only to `/api/soar/runs/{id}/callback`), plus an importable starter workflow. Without installing them, the same checks fit in a Code node:

Signing and verifying in an n8n **Code** node (allow the built-in: `NODE_FUNCTION_ALLOW_BUILTIN=crypto`; keep the key in an n8n credential or environment variable, here `TUM_SOAR_KEY`):

```js
const crypto = require('crypto');
const sign = (ts, body) => 'sha256=' + crypto.createHmac('sha256', $env.TUM_SOAR_KEY).update(`${ts}.${body}`).digest('hex');

// Incoming webhook: enable "Raw Body" on the Webhook node so the exact bytes are verified.
const raw = $input.first().binary.data ? Buffer.from($input.first().binary.data.data, 'base64').toString('utf8') : JSON.stringify($json.body);
const h = $json.headers;
const fresh = Math.abs(Date.now() / 1000 - Number(h['x-tum-timestamp'])) <= 300;
const valid = fresh && crypto.timingSafeEqual(Buffer.from(sign(h['x-tum-timestamp'], raw)), Buffer.from(h['x-tum-signature'] ?? ''));
if (!valid) throw new Error('TUM-OpenSIEM webhook signature invalid');

// After the action: the signed callback for an HTTP Request node (POST {SIEM}{callbackPath}, body = callbackBody).
const payload = JSON.parse(raw);
const ts = Math.floor(Date.now() / 1000).toString();
const callbackBody = JSON.stringify({ deliveryId: payload.deliveryId, status: 'succeeded', detail: 'blocked on edge firewall' });
return [{ json: { callbackUrl: payload.callbackPath, callbackBody, headers: { 'X-Tum-Timestamp': ts, 'X-Tum-Signature': sign(ts, callbackBody) } } }];
```

Test vector (asserted by `SoarPlaybookTests`): key `soar-webhook-signing-key-0123456789abcdef`, timestamp `1796220000`, body `{"deliveryId":"r1.0","status":"succeeded"}` → `sha256=87ec9fabc48ba6199a9dba81b4c29e0524825710ba232817eeab02cd5cbff85c`.

---

## AI Containment Copilot & Approval Gate — approval gate & WORM audit `IMPLEMENTED`; SOAR execution backends `PLANNED` (TS-8)

`POST /api/ai/analyze` may return `containmentProposals`: structured actions the model recommends (`block-indicator`, `revoke-session`, `isolate-host`). Anything else the model says is dropped, at most 10 survive, and **none is executed from model output**.

| Step | Who | What is recorded |
| :--- | :--- | :--- |
| Proposal | the AI analysis | `pending` proposal with id, recommendation digest (SHA-256 over action, target, reason and the analysis prompt hash) and a blast-radius preview measured on recent telemetry |
| Approve | `incidents:write` operator + justification (10-1000 chars) | runs the configured `IContainmentExecutor` (SOAR playbook) → `executed` / `execution-failed`; without an executor → `approved-awaiting-executor` (recorded, not executed) |
| Reject | `incidents:write` operator + justification | `rejected`, no action |

Every decision appends a `CONTAINMENT.APPROVED` / `CONTAINMENT.REJECTED` entry to the WORM ledger (operator, proposal, digest, analysis prompt hash, justification) **before** anything is dispatched; if the ledger refuses it, the proposal is released back to pending and nothing runs. The outcome follows as `CONTAINMENT.OUTCOME`; an outcome the ledger refuses is kept and written on the next decision, without re-executing. An interrupted execution is recorded as `execution-interrupted` for reconciliation with the backend, never retried automatically. A proposal can be decided once (a second decision gets 409). Endpoints: `GET /api/containment/proposals?status=`, `POST /api/containment/proposals/{id}/approve|reject` with `{ "justification": "..." }`. The AI Analyzer view renders the proposals as Approve & Execute / Reject cards for operators with `incidents:write`.

Proposals are kept in memory (2,000, decided ones evicted first); the WORM entries are the durable record. Execution backends arrive with the SOAR playbooks (TS-8).

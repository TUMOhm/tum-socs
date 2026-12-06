// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json.Serialization;

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>Containment action kinds a playbook step may take.</summary>
public static class SoarActionKinds
{
    /// <summary>
    /// Ask the integration (EDR/agent) behind the webhook to network-isolate the host. The host comes only from an
    /// agent-sourced alert (agent:{hostname}); any other alert has no host and the step fails.
    /// </summary>
    public const string IsolateHost = "isolate-host";

    /// <summary>Ask the identity integration behind the webhook to revoke the user's sessions and tokens.</summary>
    public const string RevokeSessions = "revoke-sessions";

    /// <summary>Ask the firewall/WAF integration behind the webhook to block the source address.</summary>
    public const string BlockIp = "block-ip";

    /// <summary>Send a notification through the configured alert channels (no external change).</summary>
    public const string Notify = "notify";

    public static readonly IReadOnlyList<string> All = [IsolateHost, RevokeSessions, BlockIp, Notify];
}

/// <summary>Which alert field a step acts on.</summary>
public static class SoarTargets
{
    public const string ClientIp = "client-ip";
    public const string User = "user";
    public const string Host = "host";

    public static readonly IReadOnlyList<string> All = [ClientIp, User, Host];
}

public static class SoarRunStatuses
{
    public const string AwaitingApproval = "awaiting-approval";
    public const string Running = "running";
    public const string Completed = "completed";
    public const string Failed = "failed";
    public const string Rejected = "rejected";
}

/// <summary>When a playbook fires: every criterion that is set must match the alert.</summary>
public sealed record SoarTriggerDto
{
    /// <summary>Fires when the alert came from one of these Sigma rule ids (correlation rules included).</summary>
    public IReadOnlyList<string> RuleIds { get; set; } = Array.Empty<string>();

    /// <summary>Fires when the alert's standard action is one of these (e.g. IDENTITY_RBA, BEHAVIORAL_LOTL_INTENT_CHAIN).</summary>
    public IReadOnlyList<string> StandardActions { get; set; } = Array.Empty<string>();

    /// <summary>Minimum severity band name (Low, Medium, High, Critical). Empty: any.</summary>
    public string? MinSeverity { get; init; }
}

public sealed record SoarStepDto
{
    public string Action { get; set; } = SoarActionKinds.Notify;
    public string Target { get; set; } = SoarTargets.ClientIp;
}

/// <summary>A containment playbook: trigger, ordered steps, approval policy and acknowledgement SLA.</summary>
/// <remarks>Settable (not init) so source-generated JSON keeps the defaults of omitted properties: a stored playbook without
/// RequiresApproval must still require approval.</remarks>
public sealed record SoarPlaybookDto
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public SoarTriggerDto Trigger { get; set; } = new();
    public IReadOnlyList<SoarStepDto> Steps { get; set; } = Array.Empty<SoarStepDto>();

    /// <summary>Containment steps wait for an analyst (default). False runs immediately: only for low-blast playbooks.</summary>
    public bool RequiresApproval { get; set; } = true;

    /// <summary>Minutes an awaiting run may wait before it is escalated.</summary>
    public int SlaMinutes { get; set; } = 15;

    /// <summary>HTTPS endpoint of the automation (EDR, firewall, IdP) that performs isolate/revoke/block steps.</summary>
    public string? WebhookUrl { get; init; }
}

public sealed record SoarStepResultDto
{
    public string Action { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public bool Succeeded { get; init; }
    public string Detail { get; init; } = string.Empty;

    /// <summary>The webhook delivery's idempotency key, "{runId}.{stepIndex}" (null for notify steps).</summary>
    public string? DeliveryId { get; init; }

    /// <summary>The automation's own signed report of the action: "succeeded" or "failed"; null until it reports.</summary>
    public string? CallbackStatus { get; init; }

    public string? CallbackDetail { get; init; }
}

/// <summary>Headers of a signed SOAR webhook or callback.</summary>
public static class SoarHeaders
{
    /// <summary>Unix seconds; the signature covers "{timestamp}.{body}".</summary>
    public const string Timestamp = "X-Tum-Timestamp";

    /// <summary>"sha256=" + lowercase hex HMAC-SHA256 of "{timestamp}.{body}" under Siem:SoarWebhookSigningKey.</summary>
    public const string Signature = "X-Tum-Signature";

    /// <summary>The delivery id, also sent as Idempotency-Key.</summary>
    public const string Delivery = "X-Tum-Delivery";
}

/// <summary>Body of the automation's signed callback (POST /api/soar/runs/{id}/callback).</summary>
public sealed record SoarCallbackRequest
{
    public string? DeliveryId { get; init; }

    /// <summary>"succeeded" or "failed".</summary>
    public string? Status { get; init; }

    public string? Detail { get; init; }
}

/// <summary>One triggering of a playbook: what fired it, its approval, step results and SLA state.</summary>
public sealed record SoarRunDto
{
    public string Id { get; init; } = string.Empty;
    public string PlaybookId { get; init; } = string.Empty;
    public string PlaybookName { get; init; } = string.Empty;
    public string AlertTitle { get; init; } = string.Empty;
    public string AlertSeverity { get; init; } = string.Empty;
    public string? ClientIp { get; init; }
    public string? UserId { get; init; }
    public string? Host { get; init; }
    public string Status { get; init; } = SoarRunStatuses.AwaitingApproval;
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset SlaDueUtc { get; init; }
    public bool Escalated { get; init; }
    public string? DecidedBy { get; init; }
    public string? Justification { get; init; }
    [JsonIgnore]
    public string? TenantId { get; init; }
    public IReadOnlyList<SoarStepResultDto> Results { get; init; } = Array.Empty<SoarStepResultDto>();

    /// <summary>
    /// The playbook definition as it was when the alert triggered this run. Approval executes exactly this snapshot:
    /// later edits to the playbook never change what an approver approves.
    /// </summary>
    public SoarPlaybookDto Definition { get; init; } = new();

    /// <summary>SHA-256 of <see cref="Definition"/>, recorded in the run, decision and step audit entries.</summary>
    public string DefinitionSha256 { get; init; } = string.Empty;
}

public sealed record SoarDecisionRequest
{
    public string Justification { get; init; } = string.Empty;
}

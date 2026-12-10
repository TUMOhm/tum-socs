// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>
/// Configuration options for external notification SSRF guardrails and retry reliability.
/// </summary>
public sealed class ExternalNotificationOptions
{
    public const string SectionName = "Notification";

    public bool BlockPrivateIps { get; set; } = true;
    public List<string> AllowedHosts { get; set; } = new();
    public int MaxRetries { get; set; } = 3;
    public int InitialBackoffMs { get; set; } = 500;
    public int TimeoutSeconds { get; set; } = 15;
}

/// <summary>
/// Immutable audit record of an outbound notification delivery attempt.
/// </summary>
public sealed class NotificationDeliveryAuditRecord
{
    public string DeliveryId { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
    public string ChannelId { get; set; } = string.Empty;
    public string ChannelName { get; set; } = string.Empty;
    public string ChannelType { get; set; } = string.Empty;
    public string AlertId { get; set; } = string.Empty;
    public string SeverityBand { get; set; } = string.Empty;
    public bool Succeeded { get; set; }
    public int AttemptCount { get; set; }
    public int? StatusCode { get; set; }
    public string? ErrorDetail { get; set; }
    public DateTimeOffset DeliveredAtUtc { get; set; }
}

/// <summary>
/// Response envelope for recent external notification delivery audit records.
/// </summary>
public sealed class NotificationDeliveryListResponse
{
    public IReadOnlyList<NotificationDeliveryAuditRecord> Deliveries { get; set; } = Array.Empty<NotificationDeliveryAuditRecord>();
    public int TotalCount { get; set; }
}

/// <summary>
/// Internal dispatch projection of an enabled alert channel including routing filters and credentials.
/// </summary>
public sealed class DispatchableAlertChannel
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
    public string EndpointUrl { get; set; } = string.Empty;
    public int MinRiskScore { get; set; } = 70;
    public IReadOnlyList<string> SeverityFilter { get; set; } = Array.Empty<string>();
    public IReadOnlyList<string> RuleTagFilter { get; set; } = Array.Empty<string>();
    public string? SigningSecret { get; set; }
    public string? SmtpHost { get; set; }
    public int? SmtpPort { get; set; }
    public bool SmtpUseTls { get; set; } = true;
    public string? SmtpUsername { get; set; }
    public string? SmtpPassword { get; set; }
    public string? SmtpFromAddress { get; set; }
    public IReadOnlyList<string> SmtpToAddresses { get; set; } = Array.Empty<string>();
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Persistence;

namespace Tum.Siem.Application.Ports.Persistence;

/// <summary>
/// Typed persistence abstraction for TUM-OpenSIEM application control-plane state
/// (Users, Revoked Tokens, System Settings, AI Provider Config &amp; History, Alert Channels,
/// Endpoint Agents, and Security Incidents).
/// </summary>
public interface IControlPlaneStore
{
    /// <summary>
    /// Human-readable backend identifier exposed in status diagnostics (e.g., <c>PostgreSQL</c>).
    /// </summary>
    string BackendName { get; }

    /// <summary>
    /// Idempotently creates or upgrades required control-plane tables and additive columns.
    /// </summary>
    Task EnsureSchemaAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Executes a live database connectivity probe. Returns <c>false</c> when unreachable without throwing.
    /// </summary>
    Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default);

    // Users & Revoked Tokens
    IReadOnlyList<ControlPlaneUserRecord> LoadUsers();
    void UpsertUser(ControlPlaneUserRecord user);

    /// <summary>
    /// Atomically inserts a new user account only if <c>username</c> does not already exist.
    /// Returns <c>true</c> if inserted, <c>false</c> if a conflicting account already exists.
    /// </summary>
    bool TryInsertUser(ControlPlaneUserRecord user)
    {
        UpsertUser(user);
        return true;
    }

    bool DeleteUser(string username);

    /// <summary>
    /// Replaces only an account's permissions, and only while the stored list still equals <paramref name="expected"/>
    /// (a compare-and-set): a concurrent change by another instance is never overwritten, and no other column is
    /// touched. Returns whether it was applied. Stores without support apply nothing.
    /// </summary>
    bool TryUpdatePermissions(string username, IReadOnlyList<string> expected, IReadOnlyList<string> updated, DateTimeOffset updatedAtUtc) => false;

    IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc);
    void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token);
    int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc);

    // System Settings
    ControlPlaneSettingRecord? LoadSettingJson(string settingKey);
    void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc);
    bool DeleteSettingJson(string settingKey) => false;

    // AI Provider Config & Analysis History
    ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default");
    void UpsertAiConfig(ControlPlaneAiConfigRecord config);
    void AppendAiHistory(ControlPlaneAiHistoryRecord entry);
    IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50);

    // Alert Channels
    IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels();
    void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel);
    bool DeleteAlertChannel(string channelId);

    // Endpoint Agents
    IReadOnlyList<ControlPlaneAgentRecord> LoadAgents();
    void UpsertAgent(ControlPlaneAgentRecord agent);
    bool DeleteAgent(string agentId);

    // Security Incidents
    IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents();
    void UpsertIncident(ControlPlaneIncidentRecord incident);
    bool DeleteIncident(string incidentId);

    /// <summary>
    /// Writes the incident only while the stored row still has <paramref name="expectedStatus"/> and
    /// <paramref name="expectedAssignedTo"/> (the values the caller's checks used); returns false, writing nothing,
    /// when another writer changed either. The default is for single-writer stores.
    /// </summary>
    bool UpsertIncidentIfUnchanged(ControlPlaneIncidentRecord incident, string expectedStatus, string? expectedAssignedTo)
    {
        UpsertIncident(incident);
        return true;
    }

    /// <summary>
    /// Atomically claims the pending SLA breach steps of one incident, so replicas sharing a store do not both emit
    /// them. Returns null when another writer holds an unexpired claim or nothing is pending. The default is for
    /// single-writer stores.
    /// </summary>
    IncidentSlaBreachClaim? ClaimIncidentSlaBreach(string incidentId, DateTimeOffset nowUtc, TimeSpan lease) => new(false, false);

    /// <summary>
    /// Reads the SLA breach steps another writer sharing this store may have completed. Returns null when the incident no
    /// longer exists. The default is for single-writer stores, where nobody else records progress: no steps, still present.
    /// </summary>
    IncidentSlaBreachProgress? ReadIncidentSlaBreachProgress(string incidentId) => new(null, null);

    /// <summary>
    /// Releases the claim taken at <paramref name="claimedAtUtc"/>; a newer claim by another writer is left in place.
    /// </summary>
    void ReleaseIncidentSlaBreachClaim(string incidentId, DateTimeOffset? claimedAtUtc) { }

    /// <summary>
    /// Records SLA breach progress on the stored row only: the escalation and notification marks are set when given
    /// and never cleared, no other column changes, and a deleted row is not recreated. Returns false when the row no
    /// longer exists.
    /// </summary>
    bool MarkIncidentSlaBreachProgress(
        string incidentId,
        DateTimeOffset? escalatedAtUtc,
        DateTimeOffset? notifiedAtUtc,
        DateTimeOffset updatedAtUtc) => throw new NotSupportedException("This store cannot record SLA breach progress.");

    // Reports Center (TS-270)
    IReadOnlyList<ControlPlaneReportTemplateRecord> LoadReportTemplates() => Array.Empty<ControlPlaneReportTemplateRecord>();
    void UpsertReportTemplate(ControlPlaneReportTemplateRecord template) { }
    bool DeleteReportTemplate(string templateId) => false;

    IReadOnlyList<ControlPlaneReportScheduleRecord> LoadReportSchedules() => Array.Empty<ControlPlaneReportScheduleRecord>();
    void UpsertReportSchedule(ControlPlaneReportScheduleRecord schedule) { }
    bool DeleteReportSchedule(string scheduleId) => false;

    void AppendReportDeliveryRun(ControlPlaneReportDeliveryRunRecord run) { }
    IReadOnlyList<ControlPlaneReportDeliveryRunRecord> LoadRecentReportDeliveryRuns(int limit = 50) => Array.Empty<ControlPlaneReportDeliveryRunRecord>();
}

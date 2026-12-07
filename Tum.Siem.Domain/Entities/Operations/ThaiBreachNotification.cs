// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>
/// A pre-filled draft of a Thai breach/incident notification built from an incident case. The SIEM fills what it
/// knows (timeline, severity, evidence ids); the organization completes <see cref="FieldsToComplete"/> and decides
/// whether and when to notify. Not legal advice and not a submission.
/// </summary>
public sealed record ThaiBreachNotificationDraft
{
    public string Form { get; init; } = string.Empty;
    public string Authority { get; init; } = string.Empty;
    public string LegalBasis { get; init; } = string.Empty;
    public string IncidentId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Severity { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string ProposedCsaLevel { get; init; } = string.Empty;
    public DateTimeOffset CaseOpenedAtUtc { get; init; }
    /// <summary>PDPA: 72 hours after the case was opened. Null when the law sets no fixed hour count.</summary>
    public DateTimeOffset? NotifyByUtc { get; init; }
    public string Deadline { get; init; } = string.Empty;
    public string? SourceIp { get; init; }
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> RelatedLogIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Timeline { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> FieldsToComplete { get; init; } = Array.Empty<string>();
    public string Disclaimer { get; init; } = string.Empty;
}

public static class ThaiBreachNotification
{
    public const string PdpaForm = "pdpa";
    public const string CsaForm = "csa";

    /// <summary>Statuses that still need action; resolved and false_positive cases are closed.</summary>
    public static bool IsUnresolved(SecurityIncidentDto incident)
        => incident.Status is "open" or "investigating" or "contained";

    /// <summary>Severity that may mean a notifiable breach or a serious/critical CII threat.</summary>
    public static bool IsHighOrCritical(SecurityIncidentDto incident)
        => incident.Severity.Equals("High", StringComparison.OrdinalIgnoreCase) || incident.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase);

    /// <summary>An unresolved High/Critical case opened 72 hours or more before <paramref name="now"/>.</summary>
    public static bool IsPastPdpaDeadline(SecurityIncidentDto incident, DateTimeOffset now)
        => IsUnresolved(incident) && IsHighOrCritical(incident) && incident.CreatedAtUtc.AddHours(72) <= now;

    /// <summary>
    /// Proposed Cybersecurity Act B.E. 2562 s.60 threat level from SIEM severity. The CII operator and regulator
    /// decide the actual level; this is a starting point only.
    /// </summary>
    public static string ProposedCsaLevel(string severity) => severity switch
    {
        _ when severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) => "critical (วิกฤติ)",
        _ when severity.Equals("High", StringComparison.OrdinalIgnoreCase) => "serious (ร้ายแรง)",
        _ => "non-serious (ไม่ร้ายแรง)"
    };

    /// <returns>The draft, or null for an unknown form.</returns>
    public static ThaiBreachNotificationDraft? Build(SecurityIncidentDto incident, string form)
    {
        ArgumentNullException.ThrowIfNull(incident);
        bool pdpa = string.Equals(form, PdpaForm, StringComparison.OrdinalIgnoreCase);
        if (!pdpa && !string.Equals(form, CsaForm, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var timeline = new List<string> { $"{incident.CreatedAtUtc:u} {incident.CreatedBy}: case opened: {incident.Title}" };
        timeline.AddRange(incident.Notes.OrderBy(n => n.CreatedAtUtc).Select(n => $"{n.CreatedAtUtc:u} {n.Author}: {n.Content}"));

        return new ThaiBreachNotificationDraft
        {
            Form = pdpa ? PdpaForm : CsaForm,
            Authority = pdpa
                ? "Office of the Personal Data Protection Committee (PDPC)"
                : "Sector regulator and National Cyber Security Agency (NCSA / สกมช.)",
            LegalBasis = pdpa
                ? "Personal Data Protection Act B.E. 2562 s.37(4)"
                : "Cybersecurity Act B.E. 2562 s.57-58 (threat report), s.60 (threat level)",
            IncidentId = incident.IncidentId,
            Title = incident.Title,
            Severity = incident.Severity,
            Status = incident.Status,
            ProposedCsaLevel = ProposedCsaLevel(incident.Severity),
            CaseOpenedAtUtc = incident.CreatedAtUtc,
            NotifyByUtc = pdpa ? incident.CreatedAtUtc.AddHours(72) : null,
            Deadline = pdpa
                ? "Within 72 hours of becoming aware of the breach, unless it is unlikely to risk data subjects' rights. Counted here from case opening: use the earlier time if the organization knew sooner."
                : "Without delay once a threat to a CII system is found.",
            SourceIp = incident.SourceIp,
            MitreTechniques = incident.MitreTechniques,
            RelatedLogIds = incident.RelatedLogIds,
            Timeline = timeline,
            FieldsToComplete = pdpa
                ?
                [
                    "Data controller name and contact; DPO contact",
                    "Nature of the breach (confidentiality, integrity or availability)",
                    "Categories and approximate number of data subjects and personal data records",
                    "Likely consequences for data subjects",
                    "Measures taken or proposed, including to reduce harm",
                    "Whether data subjects are notified (required without delay when the risk is high)",
                    "Reason for any delay beyond 72 hours"
                ]
                :
                [
                    "CII organization, sector and regulator",
                    "Affected CII systems and services",
                    "Confirmed threat level (s.60) and the reason",
                    "Impact on service availability",
                    "Response actions taken and planned"
                ],
            Disclaimer = "Draft generated from SIEM data for the organization to complete and verify. Not legal advice, not a submission, and the SIEM does not record whether a notification was made."
        };
    }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Executive, IT-ops and technical-appendix layouts of the same telemetry: the WORM ledger (serious events, data-leak
/// blocks, chain integrity), the KEV urgent queue, the agent fleet and the active rules. The executive layout speaks in
/// business outcomes with risk-appetite traffic lights; the appendix keeps the raw rule ids, techniques and hashes.
/// ponytail: periods are measured over the newest ledger entries the storage serves (its recent-entry window, at
/// most <see cref="SampleSize"/>); the response states how many were read and whether they cover both periods, and
/// trends are withheld when they don't. A ClickHouse aggregate is the upgrade path for exact figures at high volume.
/// </summary>
public sealed class PersonaReportService : IPersonaReportService
{
    public const int SampleSize = 20_000;
    private const int MaxFindings = 50;

    private readonly ITamperProofLogStorage _storage;
    private readonly IKevPrioritizerService _kev;
    private readonly IAgentFleetService _fleet;
    private readonly ISigmaRuleEngine _rules;
    private readonly TimeProvider _time;
    private readonly int _readLimit;

    public PersonaReportService(ITamperProofLogStorage storage, IKevPrioritizerService kev, IAgentFleetService fleet, ISigmaRuleEngine rules,
        TimeProvider? timeProvider = null, TumLogOptions? logOptions = null)
    {
        // The storage serves at most its recent-entry window: ask for exactly that, so "fewer than asked" means "all there is".
        _readLimit = Math.Min(SampleSize, Math.Max(1, logOptions?.RecentEntryCacheSize ?? new TumLogOptions().RecentEntryCacheSize));
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _kev = kev ?? throw new ArgumentNullException(nameof(kev));
        _fleet = fleet ?? throw new ArgumentNullException(nameof(fleet));
        _rules = rules ?? throw new ArgumentNullException(nameof(rules));
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<PersonaReportResponse> BuildAsync(int windowDays = 30, CancellationToken cancellationToken = default)
    {
        int days = Math.Clamp(windowDays, 1, 365);
        DateTimeOffset now = _time.GetUtcNow();
        DateTimeOffset start = now.AddDays(-days), previousStart = now.AddDays(-2 * days);

        var snapshot = await _storage.VerifyChainWithRecentEntriesAsync(_readLimit, cancellationToken).ConfigureAwait(false);
        int sampled = snapshot.RecentEntries.Count;
        DateTimeOffset? oldest = sampled == 0 ? null : snapshot.RecentEntries.Min(e => e.TimestampUtc);
        // Only a sample that holds the whole ledger proves coverage: entries are kept newest-appended, not time-ordered,
        // so one old (backdated) timestamp in a full window says nothing about what was evicted.
        bool coversBothPeriods = sampled < _readLimit || snapshot.TotalEntryCount is { } total && total <= sampled;
        var current = snapshot.RecentEntries.Where(e => e.TimestampUtc > start && e.TimestampUtc <= now).ToList();
        var previous = snapshot.RecentEntries.Where(e => e.TimestampUtc > previousStart && e.TimestampUtc <= start).ToList();
        var kev = _kev.GetUrgentQueue();
        var fleet = _fleet.GetFleetSummary();
        var activeRules = _rules.GetRules().Where(r => r.Enabled).ToList();

        int serious = current.Count(IsSerious), seriousBefore = previous.Count(IsSerious);
        int leaks = current.Sum(PiiLeaks), leaksBefore = previous.Sum(PiiLeaks);
        int reporting = fleet.Agents.Count(a => a.Status == AgentStatusValues.Active);
        double coverage = fleet.Agents.Count == 0 ? 0 : Math.Round(100.0 * reporting / fleet.Agents.Count, 1);

        var kpis = new List<ReportKpiDto>
        {
            Kpi("serious-alerts", "Serious security alerts", serious, coversBothPeriods ? seriousBefore : null, Rag(serious, 5, 20),
                serious == 0 ? "No serious attack activity was detected." : $"{serious} events needed urgent attention from the security team."),
            Kpi("overdue-patches", "Overdue fixes for actively exploited flaws", kev.OverdueCount, null, Rag(kev.OverdueCount, 0, 2),
                kev.OverdueCount == 0 ? "Every known-exploited weakness is inside its fix deadline." : "Attackers are already using these weaknesses, and their fix deadline has passed."),
            Kpi("exposed-systems", "Systems exposed to actively exploited flaws", kev.AffectedHostCount, null, Rag(kev.AffectedHostCount, 0, 2),
                kev.AffectedHostCount == 0 ? "No system runs software that attackers are known to exploit." : $"{kev.AffectedHostCount} systems run software attackers are known to exploit."),
            Kpi("data-leaks-caught", "Personal-data leaks caught and redacted", leaks, coversBothPeriods ? leaksBefore : null, Rag(leaks, 0, 3),
                leaks == 0 ? "No personal data was seen in outgoing responses." : "Personal data showed up in outgoing responses and was redacted from the record; the source should be fixed."),
            fleet.Agents.Count == 0
                // No enrolled systems is not "fully covered": it means nothing is being watched on the endpoints yet.
                ? Kpi("monitoring-coverage", "Systems under active monitoring (%)", 0, null, ReportStatus.Amber,
                    "No systems are enrolled for monitoring yet, so endpoint activity is not visible.", display: "None enrolled")
                : Kpi("monitoring-coverage", "Systems under active monitoring (%)", coverage, null, coverage >= 95 ? ReportStatus.Green : coverage >= 80 ? ReportStatus.Amber : ReportStatus.Red,
                    $"{reporting} of {fleet.Agents.Count} enrolled systems are reporting; silent systems are blind spots.", display: $"{coverage.ToString("0.#", CultureInfo.InvariantCulture)}%"),
            Kpi("audit-trail", "Tamper-proof audit trail intact", snapshot.ChainIntact ? 1 : 0, null, snapshot.ChainIntact ? ReportStatus.Green : ReportStatus.Red,
                snapshot.ChainIntact ? "The evidence record is complete and unaltered (legal retention holds)." : "The evidence record failed verification and must be investigated before it is relied on.",
                display: snapshot.ChainIntact ? "Yes" : "No"),
            Kpi("detections-in-force", "Attack detections switched on", activeRules.Count, null,
                activeRules.Count >= 20 ? ReportStatus.Green : activeRules.Count >= 10 ? ReportStatus.Amber : ReportStatus.Red,
                $"{activeRules.Count} automated checks watch for known attack behaviour."),
        };

        var decisions = new List<string>();
        foreach (var k in kpis.Where(k => k.Status == ReportStatus.Red))
        {
            decisions.Add(k.Key switch
            {
                "serious-alerts" => $"Confirm the security team has capacity to handle {serious} serious alerts, or approve outside help.",
                "overdue-patches" => $"Approve emergency maintenance windows to fix {kev.OverdueCount} overdue, actively exploited weaknesses.",
                "exposed-systems" => $"Prioritise patching or isolating the {kev.AffectedHostCount} exposed systems over planned change work.",
                "data-leaks-caught" => "Ask the owning teams to stop personal data appearing in the affected systems' responses (privacy-law exposure).",
                "monitoring-coverage" => $"Require the {fleet.Agents.Count - reporting} silent systems to be reconnected or retired.",
                "audit-trail" => "Order an investigation of the audit trail failure before using it as evidence.",
                _ => "Fund additional attack detections."
            });
        }

        if (decisions.Count == 0 && kpis.Any(k => k.Status == ReportStatus.Amber))
        {
            decisions.Add("No decision needed now; amber indicators are being worked by IT and security.");
        }
        else if (decisions.Count == 0)
        {
            decisions.Add("No decision needed: all indicators are within risk appetite.");
        }

        int red = kpis.Count(k => k.Status == ReportStatus.Red), amber = kpis.Count(k => k.Status == ReportStatus.Amber);
        string trend = !coversBothPeriods ? "no comparison: the stored history doesn't cover the previous period"
            : seriousBefore == 0 ? (serious == 0 ? "no change" : "new this period")
            : serious > seriousBefore ? $"up {Pct(serious, seriousBefore):0}%" : serious < seriousBefore ? $"down {-Pct(serious, seriousBefore):0}%" : "no change";

        var assets = ItOps(kev, fleet);
        var executive = new ExecutiveReportDto
        {
            Headline = red > 0 ? $"{red} indicator(s) outside risk appetite: leadership decision needed."
                : amber > 0 ? $"Within appetite, {amber} indicator(s) to watch." : "All indicators within risk appetite.",
            Kpis = kpis,
            Brief =
            [
                $"Over the last {days} days there were {serious} serious security alerts ({trend} vs the previous {days} days).",
                kev.AffectedHostCount == 0
                    ? "No company system is running software that attackers are actively exploiting."
                    : $"{kev.AffectedHostCount} systems run software attackers are actively exploiting; {kev.OverdueCount} of the fixes are past their deadline.",
                assets.Count(a => a.BusinessArea != "Internal") is var critical and > 0
                    ? $"{critical} of the affected systems support revenue, factory or personal-data services."
                    : "None of the affected systems support revenue, factory or personal-data services.",
                leaks == 0 ? "No personal data was seen in outgoing responses." : $"Personal data showed up in outgoing responses {leaks} times and was redacted from the record.",
                snapshot.ChainIntact ? "The tamper-proof evidence record is intact." : "The tamper-proof evidence record failed its integrity check."
            ],
            DecisionsRequired = decisions
        };

        return new PersonaReportResponse
        {
            GeneratedAtUtc = now,
            WindowDays = days,
            Executive = executive,
            ItOps = new ItOpsReportDto { Assets = assets },
            Technical = new TechnicalAppendixDto
            {
                EntriesSampled = sampled,
                OldestSampledUtc = oldest,
                SampleCoversBothPeriods = coversBothPeriods,
                LedgerChainIntact = snapshot.ChainIntact,
                EventsInWindow = current.Count,
                Findings = Findings(current.Where(IsSerious).OrderByDescending(e => e.TimestampUtc).Take(MaxFindings).ToList(), activeRules)
            }
        };
    }

    private static int PiiLeaks(TumLogEntry e) => e.OutboundLeaks?.Count(l => l.LeakType == OutboundLeakType.PiiLeakagePrevented) ?? 0;

    private static bool IsSerious(TumLogEntry e)
        => e.Category == LogCategory.SecurityThreat || e.Severity is "Critical" or "High";

    private static double Pct(double now, double before) => (now - before) / before * 100;

    private static string Rag(double value, double greenMax, double amberMax)
        => value <= greenMax ? ReportStatus.Green : value <= amberMax ? ReportStatus.Amber : ReportStatus.Red;

    private static ReportKpiDto Kpi(string key, string label, double value, double? previous, string status, string meaning, string? display = null) => new()
    {
        Key = key,
        Label = label,
        Value = value,
        Display = display ?? value.ToString("0.#", CultureInfo.InvariantCulture),
        Status = status,
        PreviousValue = previous,
        TrendPercent = previous is > 0 ? Math.Round(Pct(value, previous.Value), 1) : null,
        Meaning = meaning
    };

    /// <summary>Business area from the agent group (asset criticality tag): revenue, factory, personal data or internal.</summary>
    private static readonly char[] TagSeparators = ['-', '_', '.', ' ', '/', ':'];

    /// <summary>
    /// Business area from the agent group (asset criticality tag), matched on whole tokens of the group name
    /// ("payments-prod" -> Revenue, "hr-portal" -> Personal data, "remote-workstations" -> Internal).
    /// </summary>
    private static (string Area, string Impact) BusinessAreaOf(string group)
    {
        var tokens = group.ToLowerInvariant().Split(TagSeparators, StringSplitOptions.RemoveEmptyEntries).ToHashSet();
        bool Any(params string[] words) => words.Any(tokens.Contains);
        if (Any("revenue", "payment", "payments", "ecommerce", "pos", "billing", "checkout"))
        {
            return ("Revenue", "Customer payments and sales could stop or be defrauded.");
        }

        if (Any("factory", "plant", "ot", "scada", "ics", "production"))
        {
            return ("Factory", "Production lines could halt.");
        }

        if (Any("pii", "hr", "customer", "customers", "crm", "patient", "patients"))
        {
            return ("Personal data", "Personal data could be exposed (privacy-law breach notification).");
        }

        return ("Internal", "Internal work disruption; no direct customer impact.");
    }

    private static List<AssetImpactDto> ItOps(Tum.Siem.Domain.Entities.Endpoint.KevUrgentQueueResponse kev, AgentFleetSummaryResponse fleet)
    {
        var groups = fleet.Agents.ToDictionary(a => a.AgentId, a => a.AgentGroup, StringComparer.OrdinalIgnoreCase);
        return kev.Items
            .GroupBy(i => (i.AgentId, i.Hostname))
            .Select(g =>
            {
                var (area, impact) = BusinessAreaOf(groups.GetValueOrDefault(g.Key.AgentId) ?? "default");
                return new AssetImpactDto
                {
                    Hostname = g.Key.Hostname,
                    BusinessArea = area,
                    BusinessImpact = impact,
                    UrgentFixes = g.Count(),
                    Overdue = g.Any(i => i.Overdue),
                    EarliestDeadline = g.Min(i => i.DueDate),
                    Checklist = g.OrderBy(i => i.DueDate).Select(i =>
                        $"Update {i.PackageName} {i.InstalledVersion} -> {i.FixedVersion ?? "vendor fix"} by {i.DueDate:yyyy-MM-dd} ({i.CveId}{(i.KnownRansomwareUse ? ", used by ransomware" : string.Empty)})").ToList()
                };
            })
            .OrderByDescending(a => a.Overdue)
            .ThenBy(a => a.BusinessArea == "Internal")
            .ThenBy(a => a.EarliestDeadline)
            .ToList();
    }

    /// <summary>Raw evidence: rule ids and techniques from a sandbox engine (the live engine's correlation state is untouched).</summary>
    private static List<TechnicalFindingDto> Findings(List<TumLogEntry> entries, IReadOnlyList<SigmaRule> activeRules)
    {
        var sandbox = new SigmaRuleEngine();
        sandbox.RegisterRules(activeRules.Where(r => r.Correlation == null));
        return entries.Select(e =>
        {
            var matches = sandbox.Evaluate(e);
            return new TechnicalFindingDto
            {
                LogId = e.LogId,
                TimestampUtc = e.TimestampUtc,
                EventName = e.EventName,
                Severity = e.Severity,
                ClientIp = e.ClientIp,
                SigmaRuleIds = matches.Select(m => m.RuleId).Distinct().ToList(),
                MitreTechniques = matches.SelectMany(m => m.MitreTechniques).Distinct().ToList(),
                TamperProofHash = e.TamperProofHash,
                PreviousEntryHash = e.PreviousEntryHash
            };
        }).ToList();
    }
}

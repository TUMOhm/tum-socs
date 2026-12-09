// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Wave B security intelligence service powering Threat Hunting timeline/alerts,
/// 15-tactic MITRE ATT&amp;CK Matrix coverage, and Malware/Process Anomaly correlation
/// from authentic WORM storage, compiled Sigma rules, eBPF tamper alerts, and agent inventories.
/// </summary>
public sealed class ThreatHuntingService : IThreatHuntingService
{
    private static readonly (string Id, string Key, string Name)[] EnterpriseTactics =
    [
        ("TA0043", "reconnaissance", "Reconnaissance"),
        ("TA0042", "resource_development", "Resource Development"),
        ("TA0001", "initial_access", "Initial Access"),
        ("TA0002", "execution", "Execution"),
        ("TA0003", "persistence", "Persistence"),
        ("TA0004", "privilege_escalation", "Privilege Escalation"),
        ("TA0005", "defense_evasion", "Defense Evasion"),
        ("TA0112", "defense_impairment", "Defense Impairment"),   // ATT&CK v20
        ("TA0006", "credential_access", "Credential Access"),
        ("TA0007", "discovery", "Discovery"),
        ("TA0008", "lateral_movement", "Lateral Movement"),
        ("TA0009", "collection", "Collection"),
        ("TA0011", "command_and_control", "Command and Control"),
        ("TA0010", "exfiltration", "Exfiltration"),
        ("TA0040", "impact", "Impact")
    ];

    /// <summary>
    /// ATT&amp;CK techniques the bundled rules use (and their parents), with the official name and every tactic the
    /// technique belongs to, the first being where it shows when a rule's own tactic tags do not pick one of them.
    /// </summary>
    private static readonly Dictionary<string, (string Name, string[] Tactics)> KnownMitreTechniques =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["T1003"] = ("OS Credential Dumping", ["credential_access"]),
            ["T1003.001"] = ("LSASS Memory", ["credential_access"]),
            ["T1021"] = ("Remote Services", ["lateral_movement"]),
            ["T1021.002"] = ("SMB/Windows Admin Shares", ["lateral_movement"]),
            ["T1041"] = ("Exfiltration Over C2 Channel", ["exfiltration"]),
            ["T1048"] = ("Exfiltration Over Alternative Protocol", ["exfiltration"]),
            ["T1048.003"] = ("Exfiltration Over Unencrypted Non-C2 Protocol", ["exfiltration"]),
            ["T1055"] = ("Process Injection", ["defense_evasion", "privilege_escalation"]),
            ["T1059"] = ("Command and Scripting Interpreter", ["execution"]),
            ["T1059.001"] = ("PowerShell", ["execution"]),
            ["T1059.004"] = ("Unix Shell", ["execution"]),
            ["T1070"] = ("Indicator Removal", ["defense_evasion"]),
            ["T1070.001"] = ("Clear Windows Event Logs", ["defense_evasion"]),
            ["T1071"] = ("Application Layer Protocol", ["command_and_control"]),
            ["T1071.004"] = ("DNS", ["command_and_control"]),
            ["T1078"] = ("Valid Accounts", ["initial_access", "persistence", "privilege_escalation", "defense_evasion"]),
            ["T1082"] = ("System Information Discovery", ["discovery"]),
            ["T1083"] = ("File and Directory Discovery", ["discovery"]),
            ["T1087"] = ("Account Discovery", ["discovery"]),
            ["T1087.002"] = ("Domain Account", ["discovery"]),
            ["T1110"] = ("Brute Force", ["credential_access"]),
            ["T1110.001"] = ("Password Guessing", ["credential_access"]),
            ["T1110.003"] = ("Password Spraying", ["credential_access"]),
            ["T1190"] = ("Exploit Public-Facing Application", ["initial_access"]),
            ["T1203"] = ("Exploitation for Client Execution", ["execution"]),
            ["T1482"] = ("Domain Trust Discovery", ["discovery"]),
            ["T1486"] = ("Data Encrypted for Impact", ["impact"]),
            ["T1490"] = ("Inhibit System Recovery", ["impact"]),
            ["T1499"] = ("Endpoint Denial of Service", ["impact"]),
            ["T1505"] = ("Server Software Component", ["persistence"]),
            ["T1505.003"] = ("Web Shell", ["persistence"]),
            ["T1528"] = ("Steal Application Access Token", ["credential_access"]),
            ["T1539"] = ("Steal Web Session Cookie", ["credential_access"]),
            ["T1543"] = ("Create or Modify System Process", ["persistence", "privilege_escalation"]),
            ["T1547"] = ("Boot or Logon Autostart Execution", ["persistence", "privilege_escalation"]),
            ["T1547.001"] = ("Registry Run Keys / Startup Folder", ["persistence", "privilege_escalation"]),
            ["T1548"] = ("Abuse Elevation Control Mechanism", ["privilege_escalation", "defense_evasion"]),
            ["T1548.003"] = ("Sudo and Sudo Caching", ["privilege_escalation", "defense_evasion"]),
            ["T1550"] = ("Use Alternate Authentication Material", ["defense_evasion", "lateral_movement"]),
            ["T1550.001"] = ("Application Access Token", ["defense_evasion", "lateral_movement"]),
            ["T1550.004"] = ("Web Session Cookie", ["defense_evasion", "lateral_movement"]),
            ["T1552"] = ("Unsecured Credentials", ["credential_access"]),
            ["T1557"] = ("Adversary-in-the-Middle", ["credential_access", "collection"]),
            ["T1558"] = ("Steal or Forge Kerberos Tickets", ["credential_access"]),
            ["T1558.003"] = ("Kerberoasting", ["credential_access"]),
            ["T1562"] = ("Impair Defenses", ["defense_evasion"]),
            ["T1566"] = ("Phishing", ["initial_access"]),
            ["T1566.001"] = ("Spearphishing Attachment", ["initial_access"]),
            ["T1569"] = ("System Services", ["execution"]),
            ["T1569.002"] = ("Service Execution", ["execution"]),
            ["T1609"] = ("Container Administration Command", ["execution"]),

            // ATT&CK v20 (October 2026) AI-enabled systems. The tactic is the matrix column used here.
            ["T1699"] = ("Direct Prompt Injection", ["execution"]),
            ["T1698"] = ("Indirect Prompt Injection", ["execution"]),
            ["T1700"] = ("AI-Enabled Exfiltration", ["exfiltration"]),
            ["T1608"] = ("Stage Capabilities", ["resource_development"]),
            ["T1608.007"] = ("AI Result Poisoning", ["resource_development"]),
            ["T1685"] = ("Disable or Modify Tools", ["defense_impairment"]),
            ["T1685.007"] = ("Impair Autonomous Defenses", ["defense_impairment"]),
        };

    private static readonly HashSet<string> SuspiciousProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "nc", "ncat", "netcat", "socat", "xmrig", "minerd", "mimikatz",
        "lazagne", "meterpreter", "chisel", "ligolo", "cobalt", "sliver"
    };

    private static readonly HashSet<int> HighRiskC2Ports = new([4444, 5555, 6666, 6667, 1337, 31337]);

    private static readonly string[] MalwareRuleKeywords =
    [
        "malware", "ransomware", "mimikatz", "lsass", "webshell", "rootkit",
        "trojan", "backdoor", "meterpreter", "xmrig", "cryptominer", "tamper",
        "credential", "exfiltration", "injection", "prompt injection"
    ];

    private readonly ITamperProofLogStorage _storage;
    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly IAgentFleetService _agentFleet;
    private readonly IEndpointDepthService _depthService;
    private readonly IEbpfFileTracingService? _ebpfTracing;
    private readonly TimeProvider _timeProvider;

    public ThreatHuntingService(
        ITamperProofLogStorage storage,
        ISigmaRuleEngine sigmaEngine,
        IAgentFleetService agentFleet,
        IEndpointDepthService depthService,
        IEbpfFileTracingService? ebpfTracing = null,
        TimeProvider? timeProvider = null)
    {
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _agentFleet = agentFleet ?? throw new ArgumentNullException(nameof(agentFleet));
        _depthService = depthService ?? throw new ArgumentNullException(nameof(depthService));
        _ebpfTracing = ebpfTracing;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<ThreatHuntingSummaryResponse> GetThreatHuntingSummaryAsync(
        string? query = null,
        string? severity = null,
        string? technique = null,
        string? agent = null,
        int limit = 100,
        CancellationToken cancellationToken = default)
    {
        int cappedLimit = Math.Clamp(limit, 1, 500);
        IReadOnlyList<TumLogEntry> entries = await _storage
            .GetRecentEntriesAsync(800, cancellationToken)
            .ConfigureAwait(false);

        var correlated = new List<ThreatHuntingAlertItemDto>();
        foreach (TumLogEntry entry in entries)
        {
            IReadOnlyList<SigmaMatchResult> matches = _sigmaEngine.Evaluate(entry);
            bool isThreat = entry.Category == LogCategory.SecurityThreat ||
                            (entry.SecurityThreats != null && entry.SecurityThreats.Count > 0) ||
                            matches.Count > 0;

            if (!isThreat)
            {
                continue;
            }

            string effectiveSeverity = ResolveAlertSeverity(entry, matches);
            var techniques = matches
                .SelectMany(m => m.MitreTechniques)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            correlated.Add(new ThreatHuntingAlertItemDto
            {
                LogId = entry.LogId,
                TimestampUtc = entry.TimestampUtc,
                ApplicationName = entry.ApplicationName,
                ClientIp = entry.ClientIp,
                EventName = entry.EventName,
                Severity = effectiveSeverity,
                Category = entry.Category.ToString(),
                RequestPath = entry.RequestPath ?? string.Empty,
                PayloadSanitized = entry.PayloadSanitized,
                MatchedRuleIds = matches.Select(m => m.RuleId).ToList(),
                MatchedRuleTitles = matches.Select(m => m.RuleTitle).ToList(),
                MitreTechniques = techniques,
                SecurityThreats = (entry.SecurityThreats ?? new List<SecurityThreatAlert>())
                    .Select(t => $"{t.ThreatType}:{t.MatchedPattern}")
                    .ToList()
            });
        }

        IEnumerable<ThreatHuntingAlertItemDto> filtered = correlated;
        if (!string.IsNullOrWhiteSpace(query))
        {
            string q = query.Trim();
            filtered = filtered.Where(a =>
                a.EventName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.PayloadSanitized.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.ApplicationName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.ClientIp.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.MatchedRuleTitles.Any(t => t.Contains(q, StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(severity))
        {
            string s = severity.Trim();
            filtered = filtered.Where(a => string.Equals(a.Severity, s, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(technique))
        {
            string tech = technique.Trim();
            filtered = filtered.Where(a => a.MitreTechniques.Any(t => t.Contains(tech, StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(agent))
        {
            string ag = agent.Trim();
            filtered = filtered.Where(a => a.ApplicationName.Contains(ag, StringComparison.OrdinalIgnoreCase));
        }

        List<ThreatHuntingAlertItemDto> ordered = filtered
            .OrderByDescending(a => a.TimestampUtc)
            .ToList();

        DateTimeOffset now = _timeProvider.GetUtcNow();
        DateTimeOffset anchor = new(now.Year, now.Month, now.Day, now.Hour, 0, 0, TimeSpan.Zero);
        var timeline = new List<ThreatTimelineBucketDto>(12);
        for (int i = 11; i >= 0; i--)
        {
            DateTimeOffset start = anchor.AddHours(-i);
            DateTimeOffset end = start.AddHours(1);
            var inBucket = ordered.Where(a => a.TimestampUtc >= start && a.TimestampUtc < end).ToList();
            int crit = inBucket.Count(a => a.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
            int high = inBucket.Count(a => a.Severity.Equals("High", StringComparison.OrdinalIgnoreCase));
            int medLow = inBucket.Count - crit - high;

            timeline.Add(new ThreatTimelineBucketDto
            {
                BucketLabel = start.ToString("HH:00", CultureInfo.InvariantCulture),
                BucketStartUtc = start,
                TotalCount = inBucket.Count,
                CriticalCount = crit,
                HighCount = high,
                MediumLowCount = medLow
            });
        }

        var topRules = ordered
            .SelectMany(a => a.MatchedRuleTitles.Count > 0 ? a.MatchedRuleTitles : new[] { a.EventName })
            .GroupBy(n => n, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ThreatBucketStatDto { Key = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(8)
            .ToList();

        var topAgents = ordered
            .GroupBy(a => a.ApplicationName, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ThreatBucketStatDto { Key = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(6)
            .ToList();

        var topMitre = ordered
            .SelectMany(a => a.MitreTechniques)
            .GroupBy(t => t, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ThreatBucketStatDto { Key = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(10)
            .ToList();

        return new ThreatHuntingSummaryResponse
        {
            TotalEventsAnalyzed = entries.Count,
            TotalMatchedAlerts = ordered.Count,
            CriticalCount = ordered.Count(a => a.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase)),
            HighCount = ordered.Count(a => a.Severity.Equals("High", StringComparison.OrdinalIgnoreCase)),
            MediumCount = ordered.Count(a => a.Severity.Equals("Medium", StringComparison.OrdinalIgnoreCase) || a.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase)),
            LowCount = ordered.Count(a => a.Severity.Equals("Low", StringComparison.OrdinalIgnoreCase) || a.Severity.Equals("Information", StringComparison.OrdinalIgnoreCase)),
            Timeline = timeline,
            TopRules = topRules,
            TopAgents = topAgents,
            TopMitreTechniques = topMitre,
            Alerts = ordered.Take(cappedLimit).ToList()
        };
    }

    /// <summary>Entries the matrix and its drill-down evaluate: the newest ledger entries, optionally within a time window.</summary>
    public const int MitreScanWindow = 800;

    private async Task<IReadOnlyList<TumLogEntry>> MitreWindowAsync(int? hours, CancellationToken cancellationToken)
    {
        IReadOnlyList<TumLogEntry> recent = await _storage.GetRecentEntriesAsync(MitreScanWindow, cancellationToken).ConfigureAwait(false);
        if (hours is not int h || h <= 0)
        {
            return recent;
        }

        DateTimeOffset since = _timeProvider.GetUtcNow().AddHours(-Math.Min(h, 24 * 366));
        return recent.Where(e => e.TimestampUtc >= since).ToList();
    }

    public async Task<IReadOnlyList<MitreTechniqueHitDto>> GetMitreTechniqueHitsAsync(
        string techniqueId, int? hours = null, int limit = 50, CancellationToken cancellationToken = default)
    {
        string wanted = (techniqueId ?? string.Empty).Trim();
        var hits = new List<MitreTechniqueHitDto>();
        foreach (TumLogEntry entry in (await MitreWindowAsync(hours, cancellationToken).ConfigureAwait(false)).OrderByDescending(e => e.TimestampUtc))
        {
            var match = _sigmaEngine.Evaluate(entry)
                .FirstOrDefault(m => m.MitreTechniques.Any(t => string.Equals(t, wanted, StringComparison.OrdinalIgnoreCase)));
            if (match == null)
            {
                continue;
            }

            hits.Add(new MitreTechniqueHitDto
            {
                LogId = entry.LogId,
                TimestampUtc = entry.TimestampUtc,
                EventName = entry.EventName,
                ClientIp = entry.ClientIp,
                Severity = entry.Severity,
                RuleId = match.RuleId,
                RuleTitle = match.RuleTitle
            });
            if (hits.Count >= Math.Clamp(limit, 1, 200))
            {
                break;
            }
        }

        return hits;
    }

    public async Task<MitreMatrixResponse> GetMitreMatrixAsync(int? hours = null, CancellationToken cancellationToken = default)
    {
        IReadOnlyList<SigmaRule> rules = _sigmaEngine.GetRules();
        IReadOnlyList<TumLogEntry> recentEntries = await MitreWindowAsync(hours, cancellationToken).ConfigureAwait(false);

        var hitCountsByTech = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (TumLogEntry entry in recentEntries)
        {
            foreach (SigmaMatchResult match in _sigmaEngine.Evaluate(entry))
            {
                foreach (string tech in match.MitreTechniques)
                {
                    hitCountsByTech.TryGetValue(tech, out int cur);
                    hitCountsByTech[tech] = cur + 1;
                }
            }
        }

        // Group rules -> (tacticKey, techniqueId) -> List<MitreRuleMappingDto>
        var cellMap = new Dictionary<(string TacticKey, string TechId), List<MitreRuleMappingDto>>();
        var mappedRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var distinctTechs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (SigmaRule rule in rules)
        {
            List<string> techs = rule.GetMitreTechniques();
            if (techs.Count == 0) continue;

            mappedRuleIds.Add(rule.Id);
            var tacticKeys = rule.Tags
                .Where(t => t.StartsWith("attack.", StringComparison.OrdinalIgnoreCase) &&
                            !t.StartsWith("attack.t", StringComparison.OrdinalIgnoreCase))
                .Select(t => t["attack.".Length..].Trim().ToLowerInvariant().Replace('-', '_'))
                .Where(k => EnterpriseTactics.Any(et => et.Key == k))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var mapping = new MitreRuleMappingDto
            {
                RuleId = rule.Id,
                Title = rule.Title,
                Level = rule.Level.ToString().ToLowerInvariant(),
                Enabled = rule.Enabled
            };

            foreach (string tech in techs)
            {
                distinctTechs.Add(tech);
                // Each technique sits under one of its own ATT&CK tactics: the catalog's first when the rule also
                // tags it, otherwise the rule's tactic if it is one the technique belongs to (an author's choice for
                // multi-tactic techniques such as T1078), otherwise the catalog's first. A rule tag naming a tactic
                // the technique does not belong to never moves it (T1566.001 tagged execution stays Initial Access).
                string[] validTactics = TacticsOf(tech);
                string catalogTactic = validTactics[0];
                string resolvedTactic = tacticKeys.Contains(catalogTactic, StringComparer.OrdinalIgnoreCase)
                    ? catalogTactic
                    : tacticKeys.FirstOrDefault(k => validTactics.Contains(k, StringComparer.OrdinalIgnoreCase) || !IsKnown(tech))
                      ?? catalogTactic;
                var key = (resolvedTactic, tech.ToUpperInvariant());
                if (!cellMap.TryGetValue(key, out var list))
                {
                    list = new List<MitreRuleMappingDto>();
                    cellMap[key] = list;
                }
                if (list.All(x => !string.Equals(x.RuleId, rule.Id, StringComparison.OrdinalIgnoreCase)))
                {
                    list.Add(mapping);
                }
            }
        }

        var tacticColumns = new List<MitreTacticColumnDto>(EnterpriseTactics.Length);
        int totalObservedHits = 0;
        int tacticsCovered = 0;

        foreach (var (tacticId, tacticKey, tacticName) in EnterpriseTactics)
        {
            var cells = cellMap
                .Where(kvp => string.Equals(kvp.Key.TacticKey, tacticKey, StringComparison.OrdinalIgnoreCase))
                .OrderBy(kvp => kvp.Key.TechId, StringComparer.OrdinalIgnoreCase)
                .Select(kvp =>
                {
                    string techId = kvp.Key.TechId;
                    string techName = TechniqueName(techId);
                    int hits = hitCountsByTech.TryGetValue(techId, out int c) ? c : 0;
                    totalObservedHits += hits;

                    return new MitreTechniqueCellDto
                    {
                        TechniqueId = techId,
                        TechniqueName = techName,
                        TacticId = tacticId,
                        TacticName = tacticName,
                        RuleCount = kvp.Value.Count,
                        EnabledRuleCount = kvp.Value.Count(r => r.Enabled),
                        AlertHitCount = hits,
                        Rules = kvp.Value
                    };
                })
                .ToList();

            if (cells.Count > 0) tacticsCovered++;

            tacticColumns.Add(new MitreTacticColumnDto
            {
                TacticId = tacticId,
                TacticKey = tacticKey,
                TacticName = tacticName,
                TotalRules = cells.Sum(c => c.RuleCount),
                TotalAlertHits = cells.Sum(c => c.AlertHitCount),
                Techniques = cells
            });
        }

        return new MitreMatrixResponse
        {
            WindowHours = hours is > 0 ? hours : null,
            EntriesScanned = recentEntries.Count,
            TotalRulesMapped = mappedRuleIds.Count,
            DistinctTechniquesCovered = distinctTechs.Count,
            TacticsCovered = tacticsCovered,
            TotalObservedHits = totalObservedHits,
            Tactics = tacticColumns
        };
    }

    public async Task<MalwareDetectionSummaryResponse> GetMalwareSummaryAsync(
        int limit = 100,
        CancellationToken cancellationToken = default)
    {
        int cappedLimit = Math.Clamp(limit, 1, 300);
        IReadOnlyList<TumLogEntry> entries = await _storage
            .GetRecentEntriesAsync(600, cancellationToken)
            .ConfigureAwait(false);

        var findings = new List<MalwareDetectionFindingDto>();
        int sigmaMalwareHits = 0;

        foreach (TumLogEntry entry in entries)
        {
            IReadOnlyList<SigmaMatchResult> matches = _sigmaEngine.Evaluate(entry);
            var malwareMatches = matches.Where(IsMalwareRelatedMatch).ToList();
            bool hasPayloadThreat = entry.SecurityThreats != null && entry.SecurityThreats.Any(st =>
                MalwareRuleKeywords.Any(k => st.MatchedPattern.Contains(k, StringComparison.OrdinalIgnoreCase)));

            if (malwareMatches.Count == 0 && !hasPayloadThreat)
            {
                continue;
            }

            sigmaMalwareHits++;
            SigmaMatchResult? topMatch = malwareMatches.FirstOrDefault();
            findings.Add(new MalwareDetectionFindingDto
            {
                FindingId = $"sig:{entry.LogId}",
                TimestampUtc = entry.TimestampUtc,
                Hostname = entry.ApplicationName,
                Source = "SigmaMalware",
                Indicator = topMatch?.RuleTitle ?? entry.EventName,
                Severity = topMatch != null ? topMatch.Level.ToString() : entry.Severity,
                Description = entry.PayloadSanitized,
                MitreTechniques = topMatch != null ? (IReadOnlyList<string>)topMatch.MitreTechniques : Array.Empty<string>()
            });
        }

        int ebpfHits = 0;
        if (_ebpfTracing != null)
        {
            foreach (var ebpf in _ebpfTracing.GetRecentAlerts(50))
            {
                ebpfHits++;
                findings.Add(new MalwareDetectionFindingDto
                {
                    FindingId = $"ebpf:{ebpf.EventId:N}",
                    TimestampUtc = new DateTimeOffset(DateTime.SpecifyKind(ebpf.Timestamp, DateTimeKind.Utc)),
                    Hostname = ebpf.ProcessName ?? "local-sensor",
                    Source = "PassiveEbpfSensor",
                    Indicator = ebpf.FilePath,
                    Severity = "Critical",
                    Description = ebpf.ThreatDetails ?? "Binary integrity tampering detected.",
                    MitreTechniques = ["T1036", "T1565"]
                });
            }
        }

        // Authentic agent process & C2 port heuristic inspection (only flags real matches)
        var fleet = _agentFleet.GetFleetSummary();
        int agentsEvaluated = 0;
        int processesEvaluated = 0;
        int processAnomalies = 0;

        foreach (var ag in fleet.Agents)
        {
            var inv = _depthService.GetInventory(ag.AgentId);
            if (inv == null) continue;
            agentsEvaluated++;
            processesEvaluated += inv.Processes.Count;

            foreach (var proc in inv.Processes)
            {
                if (SuspiciousProcessNames.Contains(proc.Name))
                {
                    processAnomalies++;
                    findings.Add(new MalwareDetectionFindingDto
                    {
                        FindingId = $"proc:{ag.AgentId}:{proc.Pid}",
                        TimestampUtc = inv.CollectedAtUtc,
                        Hostname = ag.Hostname,
                        Source = "ProcessAnomaly",
                        Indicator = $"proc:{proc.Name} (PID {proc.Pid})",
                        Severity = "Critical",
                        Description = $"Authentic OS process list reported high-risk binary/tool '{proc.Name}' (PID {proc.Pid}, RAM {proc.WorkingSetMb:F1} MB).",
                        MitreTechniques = ["T1059", "T1496"]
                    });
                }
            }

            foreach (var port in inv.ListeningPorts)
            {
                if (HighRiskC2Ports.Contains(port.LocalPort))
                {
                    processAnomalies++;
                    findings.Add(new MalwareDetectionFindingDto
                    {
                        FindingId = $"port:{ag.AgentId}:{port.Protocol}:{port.LocalPort}",
                        TimestampUtc = inv.CollectedAtUtc,
                        Hostname = ag.Hostname,
                        Source = "ProcessAnomaly",
                        Indicator = $"listen:{port.Protocol}/{port.LocalPort}",
                        Severity = "High",
                        Description = $"Uncommon backdoor/C2 listening port {port.Protocol} {port.LocalAddress}:{port.LocalPort} observed in host socket table.",
                        MitreTechniques = ["T1071"]
                    });
                }
            }
        }

        var ordered = findings
            .OrderByDescending(f => f.TimestampUtc)
            .Take(cappedLimit)
            .ToList();

        var topIndicators = ordered
            .GroupBy(f => f.Indicator, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ThreatBucketStatDto { Key = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(6)
            .ToList();

        return new MalwareDetectionSummaryResponse
        {
            TotalDetections = ordered.Count,
            SigmaMalwareHits = sigmaMalwareHits,
            ProcessAnomalyHits = processAnomalies,
            EbpfTamperHits = ebpfHits,
            AgentsEvaluated = agentsEvaluated,
            EvaluatedProcessCount = processesEvaluated,
            TopTriggeredIndicators = topIndicators,
            Findings = ordered
        };
    }

    private static string ResolveAlertSeverity(TumLogEntry entry, IReadOnlyList<SigmaMatchResult> matches)
    {
        if (matches.Count > 0)
        {
            var top = matches.MaxBy(m => m.Level switch
            {
                SigmaRuleLevel.Critical => 4,
                SigmaRuleLevel.High => 3,
                SigmaRuleLevel.Medium => 2,
                _ => 1
            });
            if (top != null) return top.Level.ToString();
        }

        return string.IsNullOrWhiteSpace(entry.Severity) ? "Medium" : entry.Severity;
    }

    private static bool IsKnown(string techniqueId)
        => KnownMitreTechniques.ContainsKey(techniqueId) || KnownMitreTechniques.ContainsKey(ParentOf(techniqueId));

    private static string ParentOf(string techniqueId)
    {
        int dot = techniqueId.IndexOf('.');
        return dot > 0 ? techniqueId[..dot] : techniqueId;
    }

    /// <summary>The technique's ATT&amp;CK tactics (a sub-technique inherits its parent's); unknown ones go to Execution.</summary>
    private static string[] TacticsOf(string techniqueId)
        => KnownMitreTechniques.TryGetValue(techniqueId, out var exact) ? exact.Tactics
            : KnownMitreTechniques.TryGetValue(ParentOf(techniqueId), out var parent) ? parent.Tactics
            : ["execution"];

    /// <summary>Official name; a sub-technique as "Parent: Sub" like ATT&amp;CK. Unknown ids show the id.</summary>
    internal static string TechniqueName(string techniqueId)
    {
        if (!KnownMitreTechniques.TryGetValue(techniqueId, out var meta))
        {
            return techniqueId;
        }

        string parent = ParentOf(techniqueId);
        return parent != techniqueId && KnownMitreTechniques.TryGetValue(parent, out var p) ? $"{p.Name}: {meta.Name}" : meta.Name;
    }

    private static bool IsMalwareRelatedMatch(SigmaMatchResult match)
    {
        if (match.Level == SigmaRuleLevel.Critical) return true;
        return MalwareRuleKeywords.Any(k => match.RuleTitle.Contains(k, StringComparison.OrdinalIgnoreCase));
    }
}

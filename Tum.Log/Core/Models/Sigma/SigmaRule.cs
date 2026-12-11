// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Sigma
{
    /// <summary>
    /// Log source specification for Sigma rules.
    /// </summary>
    public class SigmaLogSource
    {
        /// <summary>
        /// Gets or sets the general log category (e.g. 'webserver', 'firewall', 'process_creation').
        /// </summary>
        public string? Category { get; set; }

        /// <summary>
        /// Gets or sets the target software product (e.g. 'windows', 'linux', 'apache', 'tumlog').
        /// </summary>
        public string? Product { get; set; }

        /// <summary>
        /// Gets or sets the service or subsystem (e.g. 'auth', 'syslog', 'sshd').
        /// </summary>
        public string? Service { get; set; }
    }

    /// <summary>
    /// Open Sigma Rule representation compatible with SigmaHQ specifications.
    /// Used for in-memory threat detection compiling into high-speed C# Expression Trees.
    /// </summary>
    public class SigmaRule
    {
        /// <summary>
        /// Gets or sets the unique UUID or rule identifier.
        /// </summary>
        public string Id { get; set; } = Guid.NewGuid().ToString("D");

        /// <summary>
        /// Gets or sets the human-readable rule title.
        /// </summary>
        public string Title { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the optional unique rule name (Sigma <c>name:</c>), which correlation rules may use
        /// instead of the id to reference this rule.
        /// </summary>
        public string? Name { get; set; }

        /// <summary>
        /// Gets or sets the correlation definition. When set, this is a correlation rule: it has no detection
        /// block and fires on aggregated matches of the rules it references.
        /// </summary>
        public SigmaCorrelation? Correlation { get; set; }

        /// <summary>
        /// Gets or sets the description of the threat or technique detected.
        /// </summary>
        public string Description { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the maturity status ('experimental', 'test', 'stable').
        /// </summary>
        public string Status { get; set; } = "stable";

        /// <summary>
        /// Gets or sets the severity level (Low, Medium, High, Critical).
        /// </summary>
        public SigmaRuleLevel Level { get; set; } = SigmaRuleLevel.Medium;

        /// <summary>
        /// Gets or sets the target log source.
        /// </summary>
        public SigmaLogSource LogSource { get; set; } = new SigmaLogSource();

        /// <summary>
        /// Gets or sets the list of classification tags (e.g. 'attack.t1059.001', 'attack.execution').
        /// </summary>
        public List<string> Tags { get; set; } = new List<string>();

        /// <summary>
        /// Gets or sets the detection field selectors mapping selector name to criteria.
        /// e.g. "selection" -> { "EventName": ["AUTH.LOGIN"], "PayloadSanitized|contains": ["UNION SELECT"] }
        /// </summary>
        public Dictionary<string, Dictionary<string, List<string>>> Selections { get; set; } =
            new Dictionary<string, Dictionary<string, List<string>>>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Gets or sets the boolean condition expression (e.g. 'selection', 'selection and not filter').
        /// </summary>
        public string Condition { get; set; } = "selection";

        /// <summary>
        /// Gets or sets the known benign activities that might trigger false positives.
        /// </summary>
        public List<string> FalsePositives { get; set; } = new List<string>();

        /// <summary>
        /// Gets or sets whether this rule is enabled for evaluation.
        /// Disabled rules remain visible in rule inventory but are excluded from matching.
        /// </summary>
        public bool Enabled { get; set; } = true;

        /// <summary>
        /// Gets or sets the rule author attribution (preserved for DRL-1.1 provenance).
        /// </summary>
        public string? Author { get; set; }

        /// <summary>
        /// Gets or sets the declared rule license identifier (e.g. 'DRL-1.1').
        /// </summary>
        public string? License { get; set; }

        /// <summary>
        /// Gets or sets source or reference URLs for rule provenance and attribution.
        /// </summary>
        public List<string> References { get; set; } = new List<string>();

        /// <summary>
        /// Gets or sets the rule origin source ('standard' for built-in rules, 'custom' for operator-created/uploaded rules, 'external' for runtime external rules).
        /// </summary>
        public string Source { get; set; } = "standard";

        /// <summary>
        /// Copies this rule's scalar state (such as <see cref="Enabled"/>) into a new instance; collections and the
        /// logsource object are shared, so the copy is for read-only use.
        /// </summary>
        public SigmaRule ShallowCopy() => (SigmaRule)MemberwiseClone();

        /// <summary>
        /// Extracts all MITRE ATT&amp;CK technique IDs tagged on this rule (e.g. 'T1059.001').
        /// </summary>
        public List<string> GetMitreTechniques()
        {
            var techniques = new List<string>();
            foreach (var tag in Tags)
            {
                if (tag.StartsWith("attack.t", StringComparison.OrdinalIgnoreCase))
                {
                    techniques.Add(tag.Substring("attack.".Length).ToUpperInvariant());
                }
            }
            return techniques;
        }
    }
}

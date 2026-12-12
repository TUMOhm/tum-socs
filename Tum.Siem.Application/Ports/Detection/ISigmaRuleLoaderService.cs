// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Siem.Application.Contracts.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Service contract for discovering, compiling, and managing Sigma detection rules.
/// </summary>
public interface ISigmaRuleLoaderService
{
    /// <summary>
    /// Loads all Sigma rules from the configured rules directory.
    /// </summary>
    int LoadAllRules();

    /// <summary>
    /// Registers and compiles a new Sigma rule from YAML definition.
    /// </summary>
    SigmaRule RegisterFromYaml(string yamlContent);

    /// <summary>
    /// Registers an AI-suggested Sigma rule after a stricter gate, in an isolated sandbox engine: detection rules only
    /// (no correlations), no wildcard-only selection, at least one match on the lab capture
    /// (<paramref name="positiveSamples"/>, so dead rules fail), no evasion by Windows <c>/</c> flags, no evaluation
    /// slower than 50 ms (ReDoS), and no match on a benign corpus of at least 200 events. A Markdown code fence around
    /// the YAML is stripped. The rule is tagged <c>tum.provenance.ai-suggested</c> and staged as experimental and
    /// disabled: it never goes live until an operator enables it.
    /// </summary>
    SigmaRule RegisterAiSuggestedFromYaml(string yamlContent, IReadOnlyList<Tum.Trust.Security.Core.Models.Logging.TumLogEntry>? positiveSamples);

    /// <summary>The approved benign corpus shipped with the rules (empty if it is missing or empty).</summary>
    IReadOnlyList<Tum.Trust.Security.Core.Models.Logging.TumLogEntry> GetBenignBaseline();

    /// <summary>
    /// Imports and compiles one or more Sigma rules from an uploaded configuration file (.yml, .yaml, .json, .zip).
    /// </summary>
    UploadSigmaRulesResponse ImportFromFiles(IReadOnlyList<(string FileName, Stream Content)> files);

    /// <summary>
    /// Enables or disables a loaded Sigma rule and persists the toggle state.
    /// </summary>
    bool SetRuleEnabled(string ruleId, bool enabled);

    /// <summary>
    /// Removes a Sigma rule from the engine and deletes any persisted custom rule definition and state.
    /// </summary>
    bool DeleteRule(string ruleId);

    /// <summary>
    /// Gets the absolute directory path where Sigma rules reside.
    /// </summary>
    string? ResolveRulesDirectory();

    /// <summary>
    /// Rescans built-in, custom, and configured/persisted external Sigma rule directories, validates compatibility,
    /// resolves ID collisions deterministically (built-in wins), atomically rebuilds the rule engine, and returns the report.
    /// </summary>
    SigmaExternalLoadReport ReloadExternalRules();

    /// <summary>
    /// Validates and imports external Sigma YAML rules from uploaded <c>.yml</c>/<c>.yaml</c> files or <c>.zip</c> archives
    /// with strict file-size, entry-count, decompression, and path-traversal guards, persists accepted external rules,
    /// atomically rebuilds the rule engine, and returns the compatibility report.
    /// </summary>
    SigmaExternalLoadReport ImportExternalRules(IReadOnlyList<(string FileName, Stream Content)> files);

    /// <summary>
    /// Records a request-level rejection (rejected before any file is opened) as the latest import report, so the
    /// console shows the attempt after a refresh. The catalog is not touched.
    /// </summary>
    SigmaExternalLoadReport RecordRejectedImport(string skipCode, string skipReason);

    /// <summary>
    /// Returns the compatibility report from the most recent startup scan, external reload, or external import.
    /// </summary>
    SigmaExternalLoadReport GetLastExternalLoadReport();

    /// <summary>
    /// Computes the unmapped logsource values of the loaded rules (capped lists, allowlisted alias suggestions) and the
    /// count of rules the last load quarantined. Read-only: nothing is applied or persisted.
    /// </summary>
    SigmaLogsourceHealthResponse GetLogsourceHealth();
}

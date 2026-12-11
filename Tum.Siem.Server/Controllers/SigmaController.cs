// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Server.Serialization;
using Tum.Siem.Server.DTOs.Responses;

namespace Tum.Siem.Server.Controllers;

[Authorize]
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class SigmaController : ControllerBase
{
    public const long MaxExplainPayloadBytes = 64 * 1024;
    private static readonly JsonSerializerOptions AiRequestJson = new(JsonSerializerDefaults.Web);

    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly ISigmaRuleLoaderService _ruleLoader;
    private readonly ITumPiiSanitizer _piiSanitizer;
    private readonly IDynamicRiskEngine _riskEngine;

    public SigmaController(
        ISigmaRuleEngine sigmaEngine,
        ISigmaRuleLoaderService ruleLoader,
        ITumPiiSanitizer? piiSanitizer = null,
        IDynamicRiskEngine? riskEngine = null)
    {
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _ruleLoader = ruleLoader ?? throw new ArgumentNullException(nameof(ruleLoader));
        _piiSanitizer = piiSanitizer ?? new TumPiiSanitizer();
        _riskEngine = riskEngine ?? new DynamicRiskEngine();
    }

    /// <summary>
    /// Gets metrics and full inventory of currently loaded SigmaHQ detection rules (including disabled rules).
    /// </summary>
    /// <summary>
    /// Dry-runs candidate Sigma YAML against sealed history and the benign corpus in an isolated engine: match counts,
    /// a false-positive preview and sample events (metadata only). Nothing is registered or alerted.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpPost("backtest")]
    [ProducesResponseType(typeof(SigmaBacktestResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult Backtest([FromBody] SigmaBacktestRequest? request, [FromServices] ISigmaBacktestService backtest, CancellationToken cancellationToken)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid backtest request", Status = StatusCodes.Status400BadRequest });
        }

        try
        {
            return Ok(backtest.Run(request, cancellationToken));
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid candidate rule", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    [Authorize(Policy = SiemPermissions.RulesRead)]
    [HttpGet("rules")]
    [ProducesResponseType(typeof(SigmaRulesCountResponse), StatusCodes.Status200OK)]
    public IActionResult GetRulesSummary()
    {
        var rules = _sigmaEngine.GetRules()
            .Select(r => new SigmaRuleItemDto
            {
                Id = r.Id,
                Title = r.Title,
                Description = r.Description,
                Status = r.Status,
                Level = r.Level.ToString().ToLowerInvariant(),
                LogSourceCategory = r.LogSource?.Category,
                LogSourceProduct = r.LogSource?.Product,
                LogSourceService = r.LogSource?.Service,
                Tags = r.Tags,
                MitreTechniques = r.GetMitreTechniques(),
                Condition = r.Condition,
                Selections = r.Selections,
                FalsePositives = r.FalsePositives,
                Author = r.Author,
                License = r.License,
                References = r.References,
                Enabled = r.Enabled,
                Source = string.IsNullOrWhiteSpace(r.Source) ? "standard" : r.Source
            })
            .OrderByDescending(r => r.Level switch
            {
                "critical" => 4,
                "high" => 3,
                "medium" => 2,
                _ => 1
            })
            .ThenBy(r => r.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return Ok(new SigmaRulesCountResponse
        {
            ActiveRuleCount = _sigmaEngine.ActiveRuleCount,
            TotalRuleCount = rules.Count,
            Rules = rules
        });
    }

    /// <summary>
    /// Compiles and hot-registers a community Sigma rule from raw YAML content.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpPost("rules")]
    [Consumes("text/plain", "application/x-yaml", "application/json")]
    [ProducesResponseType(typeof(RegisterSigmaRuleResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    /// <param name="origin">"ai-suggested" routes the rule through the stricter AI gate. The body is then JSON
    /// (<see cref="RegisterAiSuggestedRuleRequest"/>: the YAML plus the lab capture it must detect), and the rule is
    /// staged disabled.</param>
    public async Task<IActionResult> RegisterRule([FromQuery] string? origin = null)
    {
        using var reader = new StreamReader(Request.Body);
        string yaml = await reader.ReadToEndAsync();

        if (string.IsNullOrWhiteSpace(yaml))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Missing Rule Body",
                Detail = "A valid YAML rule definition is required in the request body.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            bool aiSuggested = string.Equals(origin, "ai-suggested", StringComparison.OrdinalIgnoreCase);
            SigmaRule rule;
            if (aiSuggested)
            {
                RegisterAiSuggestedRuleRequest? request;
                try
                {
                    request = ServerAotJson.Deserialize<RegisterAiSuggestedRuleRequest>(yaml, AiRequestJson);
                }
                catch (JsonException)
                {
                    request = null;
                }

                if (request == null || string.IsNullOrWhiteSpace(request.Yaml))
                {
                    return BadRequest(new ProblemDetails
                    {
                        Title = "Invalid AI Rule Request",
                        Detail = "An AI-suggested rule is sent as JSON: { \"yaml\": \"...\", \"positiveSamples\": [ ...events the rule must detect... ] }.",
                        Status = StatusCodes.Status400BadRequest
                    });
                }

                rule = _ruleLoader.RegisterAiSuggestedFromYaml(request.Yaml, request.PositiveSamples);
            }
            else
            {
                rule = _ruleLoader.RegisterFromYaml(yaml);
            }

            return Ok(new RegisterSigmaRuleResponse
            {
                Message = aiSuggested
                    ? "AI-suggested rule passed the gate and is staged disabled (experimental); an Administrator must enable it"
                    : "Rule registered and compiled successfully",
                RuleId = rule.Id,
                Title = rule.Title
            });
        }
        catch (Exception ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Sigma Compilation Error",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Purple-team synthesis: drafts a Sigma rule for each event type in the lab traces that no enabled rule matched.
    /// Drafts pass the AI rule gate and are staged experimental and disabled; only lab traces are accepted.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpPost("purple/synthesize")]
    [ProducesResponseType(typeof(PurpleSynthesisResult), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult SynthesizePurpleRules([FromBody] List<TumLogEntry>? traces, [FromServices] IPurpleRuleSynthesisService synthesis)
    {
        try
        {
            return Ok(synthesis.Synthesize(traces ?? new List<TumLogEntry>()));
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Purple Synthesis Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Uploads and hot-compiles one or more Sigma rule configuration files (.yml, .yaml, .json, .zip).
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpPost("rules/upload")]
    [Consumes("multipart/form-data")]
    [RequestSizeLimit(5 * 1024 * 1024)]
    [ProducesResponseType(typeof(UploadSigmaRulesResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(UploadSigmaRulesResponse), StatusCodes.Status400BadRequest)]
    public IActionResult UploadRules([FromForm] List<IFormFile>? files)
    {
        if (files == null || files.Count == 0)
        {
            return BadRequest(new UploadSigmaRulesResponse
            {
                ImportedCount = 0,
                FailedCount = 1,
                ActiveRuleCount = _sigmaEngine.ActiveRuleCount,
                Errors = new[]
                {
                    new SigmaRuleImportErrorDto
                    {
                        SourceFile = "(request)",
                        Error = "At least one .yml, .yaml, .json, or .zip rule file must be uploaded."
                    }
                }
            });
        }

        var openedStreams = new List<Stream>(files.Count);
        try
        {
            var inputs = new List<(string FileName, Stream Content)>(files.Count);
            foreach (var file in files)
            {
                var stream = file.OpenReadStream();
                openedStreams.Add(stream);
                inputs.Add((file.FileName, stream));
            }

            var result = _ruleLoader.ImportFromFiles(inputs);
            if (result.ImportedCount == 0 && result.FailedCount > 0)
            {
                return BadRequest(result);
            }

            return Ok(result);
        }
        finally
        {
            foreach (var stream in openedStreams)
            {
                stream.Dispose();
            }
        }
    }

    /// <summary>
    /// Returns the compatibility and bucket-placement report from the most recent external Sigma rule load, reload, or import.
    /// Admin-only (<c>rules:write</c>), fail closed.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpGet("external/report")]
    [ProducesResponseType(typeof(SigmaExternalLoadReport), StatusCodes.Status200OK)]
    public IActionResult GetExternalRulesReport()
    {
        return Ok(_ruleLoader.GetLastExternalLoadReport());
    }

    /// <summary>
    /// Returns logsource values of loaded rules that no decoder or alias covers (capped list), strict-allowlist alias
    /// suggestions, and the number of quarantined (incompatible) rules. Read-only and informational: it never applies
    /// an alias. Applying one goes through <c>PUT /api/sigma/engine/config</c> (administrator, validated, WORM-audited).
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesRead)]
    [HttpGet("external/logsource-health")]
    [ProducesResponseType(typeof(SigmaLogsourceHealthResponse), StatusCodes.Status200OK)]
    public IActionResult GetLogsourceHealth()
    {
        return Ok(_ruleLoader.GetLogsourceHealth());
    }

    /// <summary>
    /// Rescans built-in, custom, and external Sigma rule directories, validates compatibility, resolves ID collisions
    /// deterministically (built-in wins), and atomically rebuilds the rule engine across all tenants.
    /// Admin-only (<c>rules:write</c>), fail closed.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpPost("external/reload")]
    [ProducesResponseType(typeof(SigmaExternalLoadReport), StatusCodes.Status200OK)]
    public IActionResult ReloadExternalRules()
    {
        return Ok(_ruleLoader.ReloadExternalRules());
    }

    private const long MaxExternalImportRequestBytes = 5 * 1024 * 1024;
    private const int MaxExternalImportFilesHardCap = 200;

    /// <summary>
    /// Imports external Sigma YAML rules from a single <c>.yml</c>/<c>.yaml</c> file or a <c>.zip</c> archive of YAML rules
    /// with size, entry-count, decompression, and path-traversal guards, then atomically rebuilds the engine.
    /// Admin-only (<c>rules:write</c>), fail closed.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpPost("external/import")]
    [Consumes("multipart/form-data")]
    [RequestSizeLimit(MaxExternalImportRequestBytes)]
    [ProducesResponseType(typeof(SigmaExternalLoadReport), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(SigmaExternalLoadReport), StatusCodes.Status400BadRequest)]
    public IActionResult ImportExternalRules(IFormFileCollection? files)
    {
        if (files == null || files.Count == 0)
        {
            var emptyReport = _ruleLoader.ImportExternalRules(Array.Empty<(string, Stream)>());
            return BadRequest(emptyReport);
        }

        if (files.Count > MaxExternalImportFilesHardCap)
        {
            return BadRequest(new SigmaExternalLoadReport
            {
                HasRun = true,
                Trigger = "import",
                LoadedAtUtc = DateTimeOffset.UtcNow,
                TotalEvaluated = 1,
                SkippedCount = 1,
                ActiveRuleCount = _sigmaEngine.ActiveRuleCount,
                TotalRuleCount = _sigmaEngine.GetRules().Count,
                Rules = new[]
                {
                    new SigmaExternalRuleReportItemDto
                    {
                        SourceFile = "(request)",
                        Status = "skipped",
                        SkipCode = "ImportCapExceeded",
                        SkipReason = $"Maximum {MaxExternalImportFilesHardCap} files allowed per external import request."
                    }
                }
            });
        }

        var openedStreams = new List<Stream>();
        try
        {
            var inputs = new List<(string FileName, Stream Content)>();
            foreach (var file in files)
            {
                var stream = file.OpenReadStream();
                openedStreams.Add(stream);
                inputs.Add((file.FileName, stream));
            }

            var report = _ruleLoader.ImportExternalRules(inputs);
            if (report.LoadedCount == 0 && report.LoadedWithWarningsCount == 0 && report.SkippedCount > 0)
            {
                return BadRequest(report);
            }

            return Ok(report);
        }
        finally
        {
            foreach (var stream in openedStreams)
            {
                stream.Dispose();
            }
        }
    }

    /// <summary>
    /// Enables or disables a Sigma detection rule without deleting it.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpPatch("rules/{ruleId}/toggle")]
    [ProducesResponseType(typeof(ToggleSigmaRuleResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult ToggleRule(string ruleId, [FromBody] ToggleSigmaRuleRequest? request)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Rule ID",
                Detail = "A ruleId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Toggle Request",
                Detail = "Request body with 'enabled' boolean is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        // DoA gate: an AI-suggested or purple-synthesized rule goes live only on the action of someone holding
        // purple:operate (Administrator template), recorded by the web audit and its WORM ledger.
        if (request.Enabled
            && _sigmaEngine.GetRules().FirstOrDefault(r => string.Equals(r.Id, ruleId.Trim(), StringComparison.OrdinalIgnoreCase)) is { } target
            && (target.Tags.Contains(SigmaRuleLoaderService.AiSuggestedTag, StringComparer.OrdinalIgnoreCase)
                || target.Tags.Contains(PurpleRuleSynthesisService.SynthesizedTag, StringComparer.OrdinalIgnoreCase))
            && !(User?.HasClaim(SiemPermissions.ClaimType, SiemPermissions.PurpleOperate) ?? false))
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Approval Permission Required",
                Detail = "AI-suggested and purple-synthesized rules can only be enabled with the purple:operate permission.",
                Status = StatusCodes.Status403Forbidden
            });
        }

        bool updated = _ruleLoader.SetRuleEnabled(ruleId, request.Enabled);
        if (!updated)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Sigma Rule Not Found",
                Detail = $"No Sigma rule found with ID '{ruleId}'.",
                Status = StatusCodes.Status404NotFound
            });
        }

        return Ok(new ToggleSigmaRuleResponse
        {
            RuleId = ruleId.Trim(),
            Enabled = request.Enabled,
            ActiveRuleCount = _sigmaEngine.ActiveRuleCount,
            TotalRuleCount = _sigmaEngine.GetRules().Count
        });
    }

    /// <summary>
    /// Evaluates an ephemeral log event against active compiled Sigma rules, PII sanitizer, and risk scoring without writing to WORM storage.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesRead)]
    [HttpPost("rules/test")]
    [ProducesResponseType(typeof(TestSigmaRulesResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult TestRules([FromBody] TestSigmaRulesRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Sandbox Payload",
                Detail = "A JSON request body is required for log sandbox evaluation.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (sanitizedPayload, detections) = _piiSanitizer.SanitizeText(request.RawLog ?? string.Empty);

        var ephemeralEntry = new TumLogEntry
        {
            EventName = string.IsNullOrWhiteSpace(request.EventName) ? "SANDBOX.TEST" : request.EventName.Trim(),
            ClientIp = string.IsNullOrWhiteSpace(request.ClientIp) ? "127.0.0.1" : request.ClientIp.Trim(),
            HttpMethod = string.IsNullOrWhiteSpace(request.HttpMethod) ? null : request.HttpMethod.Trim(),
            RequestPath = string.IsNullOrWhiteSpace(request.RequestPath) ? null : request.RequestPath.Trim(),
            Severity = string.IsNullOrWhiteSpace(request.Severity) ? "Information" : request.Severity.Trim(),
            PayloadSanitized = sanitizedPayload,
            PiiRedactedCount = detections.Count,
            RedactedDetails = detections
        };

        var matches = _sigmaEngine.Evaluate(ephemeralEntry);
        var risk = _riskEngine.EvaluateRisk(ephemeralEntry, matches);

        var conditionByRuleId = _sigmaEngine.GetRules()
            .GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Condition, StringComparer.OrdinalIgnoreCase);

        var matchDtos = matches.Select(m => new TestSigmaRuleMatchDto
        {
            RuleId = m.RuleId,
            Title = m.RuleTitle,
            Level = m.Level.ToString().ToLowerInvariant(),
            MitreTechniques = m.MitreTechniques,
            Condition = conditionByRuleId.TryGetValue(m.RuleId, out string? cond) ? cond : string.Empty
        }).ToList();

        return Ok(new TestSigmaRulesResponse
        {
            SanitizedPayload = sanitizedPayload,
            PiiRedactedCount = detections.Count,
            RiskScore = risk.Score,
            SeverityBand = risk.SeverityBand.ToString(),
            MatchedCount = matchDtos.Count,
            Matches = matchDtos
        });
    }

    /// <summary>
    /// Runs a strictly off-hot-path, bounded 4-stage "Test &amp; Explain" sandbox trace
    /// (Decoder -&gt; Logsource/Alias -&gt; Required-Field Bitmask -&gt; Condition AST)
    /// against one pasted raw log line OR one recent stored event ID without persisting.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesWrite)]
    [HttpPost("explain")]
    [RequestSizeLimit(MaxExplainPayloadBytes)]
    [ProducesResponseType(typeof(SigmaExplainResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Explain(
        [FromBody] SigmaExplainRequest? request,
        [FromServices] ISigmaExplainService explainService,
        CancellationToken cancellationToken)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Trace Payload",
                Detail = "A JSON trace payload containing either 'rawLog' or 'eventId' is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        bool allowStoredEventLookup = User?.HasClaim(SiemPermissions.ClaimType, SiemPermissions.LogsRead) ?? false;

        try
        {
            var result = await explainService
                .ExplainAsync(request, allowStoredEventLookup, cancellationToken)
                .ConfigureAwait(false);
            return Ok(result);
        }
        catch (UnauthorizedAccessException ex)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Stored Event Access Denied",
                Detail = ex.Message,
                Status = StatusCodes.Status403Forbidden
            });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Recent Event Not Found",
                Detail = ex.Message,
                Status = StatusCodes.Status404NotFound
            });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Trace Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Removes an active Sigma detection rule from the engine and deletes persisted custom rule artifacts.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RulesDelete)]
    [HttpDelete("rules/{ruleId}")]
    [ProducesResponseType(typeof(DeleteSigmaRuleResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(StatusCodes.Status500InternalServerError)]
    public IActionResult DeleteRule(string ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Rule ID",
                Detail = "A ruleId path parameter is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        bool removed;
        try
        {
            removed = _ruleLoader.DeleteRule(ruleId);
        }
        catch (SigmaRuleStorageException ex)
        {
            return StatusCode(StatusCodes.Status500InternalServerError, new ProblemDetails
            {
                Title = "Sigma Rule Storage Error",
                Detail = ex.Message,
                Status = StatusCodes.Status500InternalServerError
            });
        }

        if (!removed)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Sigma Rule Not Found",
                Detail = $"No active Sigma rule found with ID '{ruleId}'.",
                Status = StatusCodes.Status404NotFound
            });
        }

        return Ok(new DeleteSigmaRuleResponse
        {
            Message = "Rule removed successfully",
            RuleId = ruleId,
            ActiveRuleCount = _sigmaEngine.ActiveRuleCount
        });
    }
}

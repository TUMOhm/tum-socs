// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Authorization;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Async telemetry from app-level AI guard SDKs (logs:ingest). Each event is validated, mapped to an agentic_runtime
/// log entry and sent through the normal ingestion pipeline (server-side PII sanitization, WORM sealing, Sigma, risk),
/// so central rules (prompt injection, tool abuse, AI exfiltration) evaluate it like any other telemetry.
/// </summary>
[ApiController]
[Route("api/ai-guard")]
[Produces("application/json")]
public sealed class AiGuardController : ControllerBase
{
    public const int MaxPreviewLength = 2_000;
    private static readonly string[] Directions = ["prompt", "response", "tool_call"];
    private static readonly string[] Modes = ["monitor", "redact", "block"];
    private static readonly string[] Decisions = ["allowed", "redacted", "blocked"];
    private static readonly Regex Label = new(@"^[A-Za-z0-9._:-]{1,64}\z", RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));
    private static readonly HashSet<string> PiiNames = new(Enum.GetNames<PiiType>(), StringComparer.Ordinal);
    private static readonly Regex Hex64 = new(@"^[0-9a-fA-F]{64}\z", RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    private readonly IEventIngestionPipeline _pipeline;

    public AiGuardController(IEventIngestionPipeline pipeline) => _pipeline = pipeline ?? throw new ArgumentNullException(nameof(pipeline));

    [Authorize(Policy = SiemPermissions.LogsIngest)]
    [HttpPost("events")]
    [ProducesResponseType(typeof(IngestLogResponse), StatusCodes.Status202Accepted)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Ingest([FromBody] AiGuardEventDto? evt, CancellationToken cancellationToken)
    {
        if (Validate(evt) is { } problem)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid AI guard event", Detail = problem, Status = StatusCodes.Status400BadRequest });
        }

        var result = await _pipeline.IngestAsync(ToLogEntry(evt!), cancellationToken);
        return Accepted(result);
    }

    public static string? Validate(AiGuardEventDto? e)
    {
        if (e == null)
        {
            return "A JSON body is required.";
        }

        if (!Label.IsMatch(e.App ?? string.Empty))
        {
            return "app must be 1-64 characters of letters, digits, '.', '_', ':' or '-'.";
        }

        if (!Directions.Contains(e.Direction) || !Modes.Contains(e.Mode) || !Decisions.Contains(e.Decision))
        {
            return $"direction must be {string.Join("/", Directions)}, mode {string.Join("/", Modes)}, decision {string.Join("/", Decisions)}.";
        }

        if (e.Decision == "blocked" && e.Mode != "block")
        {
            return "Only block mode can block.";
        }

        // Exact member names only: Enum.TryParse would also accept "5", "A, B" or padded names.
        if (e.PiiCategories.Any(c => c == null || !PiiNames.Contains(c)))
        {
            return $"piiCategories must be TumPiiSanitizer category names ({string.Join(", ", Enum.GetNames<PiiType>())}).";
        }

        if (e.PiiCategories.Count > 20 || e.InjectionSignals.Count > 20 || e.InjectionSignals.Any(s => s == null || !Label.IsMatch(s)))
        {
            return "At most 20 PII categories and 20 injection signals (short labels).";
        }

        if (e.ContentSha256 != null && !Hex64.IsMatch(e.ContentSha256))
        {
            return "contentSha256 must be 64 hex characters.";
        }

        if ((e.Preview?.Length ?? 0) > MaxPreviewLength || (e.Model?.Length ?? 0) > 128 || (e.Tool?.Length ?? 0) > 128)
        {
            return $"preview is limited to {MaxPreviewLength} characters; model and tool to 128.";
        }

        return null;
    }

    /// <summary>
    /// The agentic_runtime shape central rules read: a key=value summary (values can't forge fields: '=' becomes
    /// U+2261), with the preview last. PII is masked again by the pipeline's sanitizer before sealing.
    /// </summary>
    public static TumLogEntry ToLogEntry(AiGuardEventDto e)
    {
        static string T(string? v) => string.IsNullOrWhiteSpace(v) ? "-" : v.Trim().Replace(' ', '_').Replace('=', '\u2261');
        bool injection = e.InjectionSignals.Count > 0;
        string direction = e.Direction == "tool_call" ? "TOOL_CALL" : e.Direction.ToUpperInvariant();
        return new TumLogEntry
        {
            EventName = $"AI.GUARD.{direction}",
            StandardAction = $"AI_GUARD_{e.Decision.ToUpperInvariant()}",
            Category = injection || e.Decision == "blocked" ? LogCategory.SecurityThreat : LogCategory.AuditTrail,
            Severity = injection || e.Decision == "blocked" ? "High" : e.Decision == "redacted" || e.PiiCategories.Count > 0 ? "Medium" : "Information",
            ApplicationName = $"ai-guard:{e.App}",
            TimestampUtc = e.TimestampUtc ?? DateTimeOffset.UtcNow,
            ExecutionDurationMs = e.LatencyMs ?? 0,
            PayloadSanitized =
                $"ai_event={e.Direction} app={T(e.App)} sdk={T(e.SdkVersion)} model={T(e.Model)} tool={T(e.Tool)} mode={e.Mode} decision={e.Decision} " +
                $"pii={(e.PiiCategories.Count == 0 ? "none" : string.Join(",", e.PiiCategories))} " +
                $"injection={(injection ? string.Join(",", e.InjectionSignals) : "none")} " +
                // One signal=<label> field per signal: rules match these exactly, and the preview cannot forge them ('=' is replaced).
                string.Concat(e.InjectionSignals.Select(s => $"signal={s} ")) +
                $"content_sha256={T(e.ContentSha256)}" +
                (string.IsNullOrWhiteSpace(e.Preview) ? string.Empty : " preview: " + e.Preview.Replace('=', '\u2261'))
        };
    }
}

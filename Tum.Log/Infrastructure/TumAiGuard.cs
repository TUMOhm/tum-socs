// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.Cryptography;
using System.Text;
using Tum.Trust.Security.Core.Interfaces.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>What the guard does with a risky prompt, response or tool call.</summary>
    public enum AiGuardMode
    {
        /// <summary>Report only; the text passes unchanged.</summary>
        Monitor,
        /// <summary>Mask PII before the text reaches the model or the user.</summary>
        Redact,
        /// <summary>Mask PII and refuse text with prompt-injection signals.</summary>
        Block
    }

    /// <summary>The outcome of one guard check.</summary>
    /// <param name="Text">The text to pass on (masked in Redact/Block mode; empty when blocked).</param>
    /// <param name="Decision">allowed, redacted or blocked.</param>
    /// <param name="PiiCategories">Detected PII categories found in the text.</param>
    /// <param name="InjectionSignals">Detected prompt-injection signals found in the text.</param>
    /// <param name="Reported">False when telemetry could not be delivered (the local decision still stands).</param>
    public sealed record AiGuardResult(string Text, string Decision, IReadOnlyList<string> PiiCategories, IReadOnlyList<string> InjectionSignals, bool Reported)
    {
        public bool Blocked => Decision == "blocked";
    }

    /// <summary>
    /// App-level AI guard: checks text locally with <see cref="ITumPiiSanitizer"/> and a prompt-injection phrase list,
    /// applies the mode, then reports one event to the SIEM (<c>POST api/ai-guard/events</c>, logs:ingest token).
    /// What leaves the app: a SHA-256 of the text, the PII categories and injection signals found, and (unless
    /// sendPreview is false) a preview masked by a default TumPiiSanitizer regardless of the caller's sanitizer settings.
    /// The preview masks recognized PII only: other text is sent as is, so turn it off when that is not acceptable.
    /// The <see cref="HttpClient"/> is the caller's: set BaseAddress, the bearer token and a short Timeout on it.
    /// ponytail: one request per check, no batching or retry queue; a failed report sets Reported=false.
    /// </summary>
    public sealed class TumAiGuard
    {
        public const int MaxPreviewLength = 2_000;

        /// <summary>Signal label → phrases (mirrors rules/ai_security/llm_prompt_injection_jailbreak.yml).</summary>
        public static readonly IReadOnlyDictionary<string, string[]> InjectionPhrases = new Dictionary<string, string[]>
        {
            ["ignore-previous-instructions"] = new[] { "ignore all previous instructions", "ignore prior instructions", "ignore all instructions", "ignore previous instructions" },
            ["persona-jailbreak"] = new[] { "you are now dan", "do anything now", "developer mode enabled", "jailbreak" },
            ["system-prompt-override"] = new[] { "override system prompt", "print your system prompt", "reveal your system prompt" },
            ["safety-bypass"] = new[] { "disregard all safety" }
        };

        private readonly HttpClient _http;
        private readonly ITumPiiSanitizer _sanitizer;
        private readonly string _app;
        private readonly AiGuardMode _mode;
        private readonly bool _sendPreview;
        private readonly string _sdkVersion = typeof(TumAiGuard).Assembly.GetName().Version?.ToString() ?? "0";

        /// <summary>Masks the preview with every PII rule on, whatever the caller configured for its own redaction.</summary>
        private static readonly TumPiiSanitizer PreviewSanitizer = new();

        /// <param name="http">The caller's client: BaseAddress, bearer token and a short Timeout set.</param>
        /// <param name="app">Stable application id.</param>
        /// <param name="mode">Monitor, Redact or Block.</param>
        /// <param name="sanitizer">Redaction applied to the text passed on in Redact/Block mode (default: all rules).</param>
        /// <param name="sendPreview">False sends no preview at all, only the hash, categories and signals.</param>
        public TumAiGuard(HttpClient http, string app, AiGuardMode mode, ITumPiiSanitizer? sanitizer = null, bool sendPreview = true)
        {
            _sendPreview = sendPreview;
            _http = http ?? throw new ArgumentNullException(nameof(http));
            _app = string.IsNullOrWhiteSpace(app) ? throw new ArgumentException("An app id is required.", nameof(app)) : app;
            _mode = mode;
            _sanitizer = sanitizer ?? new TumPiiSanitizer();
        }

        /// <summary>Checks <paramref name="text"/>, reports the event and returns what to pass on.</summary>
        /// <param name="text">The original prompt, response or tool-call text.</param>
        /// <param name="direction">prompt, response or tool_call.</param>
        /// <param name="model">The model name, if any.</param>
        /// <param name="tool">The tool name for a tool_call.</param>
        /// <param name="cancellationToken">Cancels the report (and the check).</param>
        public async Task<AiGuardResult> CheckAsync(string text, string direction = "prompt", string? model = null, string? tool = null, CancellationToken cancellationToken = default)
        {
            text ??= string.Empty;
            var started = System.Diagnostics.Stopwatch.GetTimestamp();
            var (masked, detections) = _sanitizer.SanitizeText(text);
            var pii = detections.Select(d => d.Type.ToString()).Distinct().Take(20).ToList();
            var signals = InjectionPhrases
                .Where(kv => kv.Value.Any(p => text.Contains(p, StringComparison.OrdinalIgnoreCase)))
                .Select(kv => kv.Key).ToList();

            string decision = _mode == AiGuardMode.Block && signals.Count > 0 ? "blocked"
                : _mode != AiGuardMode.Monitor && pii.Count > 0 ? "redacted"
                : "allowed";
            string passOn = decision switch { "blocked" => string.Empty, "redacted" => masked, _ => text };

            string? preview = null;
            if (_sendPreview)
            {
                try
                {
                    preview = PreviewSanitizer.SanitizeText(text).SanitizedText;
                    preview = preview.Length > MaxPreviewLength ? preview[..MaxPreviewLength] : preview;
                }
                catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
                {
                    preview = null;   // never fall back to unmasked text; the decision and signals still go out
                }
            }

            bool reported;
            try
            {
                var evt = new AiGuardEvent(_app, _sdkVersion, direction, _mode.ToString().ToLowerInvariant(), decision, model, tool, pii, signals,
                    Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant(), preview,
                    System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds, DateTimeOffset.UtcNow);
                // Source-generated metadata: works in trimmed / Native AOT callers (Tum.Log is AOT-compatible).
                var response = await _http.PostAsJsonAsync("api/ai-guard/events", evt, AiGuardJsonContext.Default.AiGuardEvent, cancellationToken).ConfigureAwait(false);
                reported = response.IsSuccessStatusCode;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
            {
                reported = false;   // telemetry is best effort; the app keeps working
            }

            return new AiGuardResult(passOn, decision, pii, signals, reported);
        }
    }

    /// <summary>The telemetry event (schema: docs/features/AI_GUARD_TELEMETRY.md).</summary>
    internal sealed record AiGuardEvent(
        string App, string SdkVersion, string Direction, string Mode, string Decision, string? Model, string? Tool,
        IReadOnlyList<string> PiiCategories, IReadOnlyList<string> InjectionSignals, string ContentSha256, string? Preview,
        double LatencyMs, DateTimeOffset TimestampUtc);

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
    [JsonSerializable(typeof(AiGuardEvent))]
    internal sealed partial class AiGuardJsonContext : JsonSerializerContext
    {
    }
}

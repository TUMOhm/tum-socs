// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Model-agnostic Bring-Your-Own-Model (BYOM) AI threat analyzer service supporting
/// local (Ollama, LM Studio, vLLM, LocalAI) and cloud (OpenAI-compatible, Gemini, Anthropic) providers.
/// </summary>
public interface IAiThreatAnalyzerService
{
    /// <summary>
    /// Returns the current AI provider configuration with API keys masked.
    /// </summary>
    AiProviderConfigResponse GetConfig();

    /// <summary>
    /// Validates and atomically persists updated AI provider configuration.
    /// </summary>
    /// <param name="actor">Authenticated operator recorded as the change author.</param>
    Task<AiProviderConfigResponse> UpdateConfigAsync(
        UpdateAiProviderConfigRequest request,
        CancellationToken cancellationToken)
        => UpdateConfigAsync(request, null, cancellationToken);

    Task<AiProviderConfigResponse> UpdateConfigAsync(
        UpdateAiProviderConfigRequest request,
        string? actor = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Performs a live connectivity check against the submitted draft configuration or saved configuration.
    /// </summary>
    Task<AiConnectionTestResponse> TestConnectionAsync(
        UpdateAiProviderConfigRequest? overrideRequest = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Analyzes a single event or recent batch of sanitized security events using the configured AI provider.
    /// Fails closed when no AI provider is enabled/configured.
    /// </summary>
    /// <param name="actor">Authenticated operator recorded in the analysis history.</param>
    Task<AiThreatAnalysisResponse> AnalyzeAsync(
        AnalyzeAttackRequest request,
        CancellationToken cancellationToken)
        => AnalyzeAsync(request, null, cancellationToken);

    Task<AiThreatAnalysisResponse> AnalyzeAsync(
        AnalyzeAttackRequest request,
        string? actor = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Asks the configured model to turn an analyst's hunt question into event-query DSL, answered as JSON
    /// (<c>dslQuery</c>, <c>fromUtc</c>, <c>toUtc</c>, <c>category</c>, <c>limit</c>). Returns the model's raw text:
    /// the caller must validate it (PromptQueryValidator) before running anything.
    /// </summary>
    Task<string> ProposeHuntQueryAsync(string question, DateTimeOffset nowUtc, CancellationToken cancellationToken = default)
        => throw new NotSupportedException("This analyzer cannot translate hunt questions.");
}

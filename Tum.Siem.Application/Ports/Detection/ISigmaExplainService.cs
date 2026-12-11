// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Application port for strictly off-hot-path Sigma sandbox 4-stage explanation traces and
/// non-persisting dry-run configuration impact previews.
/// </summary>
public interface ISigmaExplainService
{
    /// <summary>
    /// Runs a bounded 4-stage trace (decoder -&gt; logsource/alias -&gt; bitmask -&gt; condition AST)
    /// against one pasted raw log line OR one recent stored event ID without persisting or invoking hot-path ingestion.
    /// </summary>
    Task<SigmaExplainResponse> ExplainAsync(
        SigmaExplainRequest request,
        bool allowStoredEventLookup,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Computes a read-only dry-run impact preview comparing current vs proposed Sigma engine routing/mode
    /// settings (bucket rule counts before/after and optional single-event match delta) without persisting.
    /// </summary>
    Task<SigmaEngineDryRunResponse> DryRunConfigAsync(
        SigmaEngineDryRunRequest request,
        bool allowStoredEventLookup,
        CancellationToken cancellationToken = default);
}

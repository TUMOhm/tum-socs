// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Ingestion;

namespace Tum.Siem.Application.Ports.Ingestion;

/// <summary>
/// Application port for the single-node Decoder Studio: sample analysis, draft preview against the Sigma logsource
/// index, and audited management of locally stored user packs and built-in pack overrides.
/// </summary>
/// <remarks>
/// Single node and local only. User packs live in a local directory beside the node's data; there is no fleet
/// distribution, approval workflow, or per-tenant pack store. Built-in pack files are never modified.
/// </remarks>
public interface IDecoderStudioService
{
    /// <summary>Tries each parse primitive against one pasted sample. The sample is never persisted.</summary>
    DecoderStudioAnalyzeResponse Analyze(DecoderStudioAnalyzeRequest request);

    /// <summary>Validates a draft pack and previews its normalized event and Sigma bucket impact. Persists nothing.</summary>
    DecoderStudioPreviewResponse Preview(DecoderStudioPreviewRequest request);

    /// <summary>Lists built-in packs (with override state) and local user packs.</summary>
    DecoderStudioInventory List();

    /// <summary>Returns a pack as structured draft and YAML. <paramref name="builtInOriginal"/> selects the pre-override built-in text.</summary>
    DecoderStudioPackDetail Get(string id, bool builtInOriginal);

    /// <summary>Creates a user pack (or a local override when <see cref="DecoderStudioSaveRequest.OverrideBuiltIn"/> is set).</summary>
    Task<DecoderStudioMutationResult> CreateAsync(DecoderStudioSaveRequest request, string actor, CancellationToken cancellationToken = default);

    /// <summary>Replaces the stored user pack <paramref name="id"/>.</summary>
    Task<DecoderStudioMutationResult> ReplaceAsync(string id, DecoderStudioSaveRequest request, string actor, CancellationToken cancellationToken = default);

    /// <summary>Copies built-in pack <paramref name="id"/> verbatim into the local user store as an override.</summary>
    Task<DecoderStudioMutationResult> OverrideBuiltInAsync(string id, string actor, CancellationToken cancellationToken = default);

    /// <summary>Imports a pack from YAML/JSON text.</summary>
    Task<DecoderStudioMutationResult> ImportAsync(DecoderStudioSaveRequest request, string actor, CancellationToken cancellationToken = default);

    /// <summary>Deletes a user pack or override; deleting an override restores the built-in pack.</summary>
    Task<DecoderStudioMutationResult> DeleteAsync(string id, string actor, CancellationToken cancellationToken = default);

    /// <summary>Exports a pack as YAML text.</summary>
    string ExportYaml(string id, bool builtInOriginal);
}

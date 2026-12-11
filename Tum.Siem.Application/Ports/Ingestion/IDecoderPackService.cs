// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Ingestion;

namespace Tum.Siem.Application.Ports.Ingestion;

/// <summary>
/// Application port for inspecting, reloading, and sandbox-validating declarative YAML/JSON decoder packs.
/// </summary>
public interface IDecoderPackService
{
    /// <summary>Returns the current immutable inventory of loaded decoder packs and validation errors.</summary>
    DecoderPackInventoryResult GetInventory();

    /// <summary>Performs an atomic reload from the configured decoder packs directory and returns the new inventory.</summary>
    DecoderPackInventoryResult Reload();

    /// <summary>
    /// Validates a YAML/JSON decoder pack definition in isolation (without mutating live pipeline state)
    /// and optionally tests it against a sample log line with PII sanitization.
    /// </summary>
    ValidateDecoderPackResult ValidateAndTest(string packText, string? sampleLine = null, string? sourceHint = null);
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Ports.Ingestion;

/// <summary>
/// Columnar store for high-frequency OT telemetry samples (1-10 Hz per device), kept out of the WORM ledger so the
/// ledger's fsync serves state changes, writes and alerts. Without one configured, samples are sealed like any event.
/// </summary>
public interface IOtTelemetryStore
{
    /// <summary>Whether samples should be routed here instead of the ledger.</summary>
    bool IsEnabled { get; }

    /// <summary>Samples dropped because the buffer was full (the store fell behind); never silently lost.</summary>
    long DroppedSamples { get; }

    /// <summary>Queues a sample for the next flush; false when the buffer is full and the sample was dropped.</summary>
    bool TryAppend(TumLogEntry sample);
}

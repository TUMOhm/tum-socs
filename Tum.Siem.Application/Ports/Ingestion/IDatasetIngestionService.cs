// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.


using Tum.Siem.Application.Contracts.Ingestion;
namespace Tum.Siem.Application.Ports.Ingestion;

/// <summary>
/// Service contract for loading realistic security telemetry datasets and executing production clean resets.
/// </summary>
public interface IDatasetIngestionService
{
    /// <summary>
    /// Gets catalog of available authentic security datasets.
    /// </summary>
    DatasetCatalogResponse GetCatalog();

    /// <summary>
    /// Ingests selected real-world attack logs into the SIEM pipeline.
    /// </summary>
    Task<DatasetOperationResult> LoadDatasetAsync(LoadDatasetRequest request, CancellationToken cancellationToken = default);
}

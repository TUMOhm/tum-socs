// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Sample datasets for demos and test environments. Answers 404 unless <c>Siem:EnableDemoTools</c> is on. There is no
/// purge endpoint: the WORM ledger is never erased through the runtime API.
/// </summary>
[Authorize]
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class DatasetController : ControllerBase
{
    private readonly IDatasetIngestionService _datasetService;
    private readonly bool _enabled;

    public DatasetController(IDatasetIngestionService datasetService, IOptions<SiemServerOptions>? options = null)
    {
        _datasetService = datasetService ?? throw new ArgumentNullException(nameof(datasetService));
        _enabled = options?.Value.EnableDemoTools ?? false;
    }

    private NotFoundObjectResult Disabled() => NotFound(new ProblemDetails
    {
        Title = "Demo tools are disabled",
        Detail = "Sample datasets are available only when Siem:EnableDemoTools is on (demo and test environments).",
        Status = StatusCodes.Status404NotFound
    });

    /// <summary>
    /// Lists available authentic security datasets (OpenSSH brute force, CVE exploits, PDPA transactions).
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("catalog")]
    [ProducesResponseType(typeof(DatasetCatalogResponse), StatusCodes.Status200OK)]
    public IActionResult GetCatalog()
    {
        if (!_enabled)
        {
            return Disabled();
        }

        var catalog = _datasetService.GetCatalog();
        return Ok(catalog);
    }

    /// <summary>
    /// Ingests authentic security attack datasets into the SIEM pipeline to demonstrate live correlation.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsIngest)]
    [HttpPost("load")]
    [ProducesResponseType(typeof(DatasetOperationResult), StatusCodes.Status200OK)]
    public async Task<IActionResult> LoadDataset([FromBody] LoadDatasetRequest? request, CancellationToken cancellationToken)
    {
        if (!_enabled)
        {
            return Disabled();
        }

        var result = await _datasetService.LoadDatasetAsync(request ?? new LoadDatasetRequest(), cancellationToken);
        return Ok(result);
    }
}

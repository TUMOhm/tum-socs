// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>Dry-runs candidate Sigma YAML against sealed history and the benign corpus, isolated from the live engine.</summary>
public interface ISigmaBacktestService
{
    /// <exception cref="ArgumentException">The YAML does not parse or compiles to no rule.</exception>
    SigmaBacktestResult Run(SigmaBacktestRequest request, CancellationToken cancellationToken = default);
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>Persona reports (executive, IT ops, technical appendix) built from the same telemetry and evidence.</summary>
public interface IPersonaReportService
{
    Task<PersonaReportResponse> BuildAsync(int windowDays = 30, CancellationToken cancellationToken = default);
}

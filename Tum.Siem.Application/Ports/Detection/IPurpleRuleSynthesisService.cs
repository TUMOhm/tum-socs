// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Drafts Sigma rules from purple-lab traces that no enabled rule matched; drafts pass the AI rule gate and are staged
/// experimental and disabled. Only lab traces are accepted.
/// </summary>
public interface IPurpleRuleSynthesisService
{
    PurpleSynthesisResult Synthesize(IReadOnlyList<TumLogEntry> traces);
}

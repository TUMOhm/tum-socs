// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Where the server finds the agent release manifest (agent-manifest.json from a release) used to fill
/// TUM_AGENT_BINARY_URL / TUM_AGENT_SHA256 into installer scripts. Unset means installers behave as before.
/// </summary>
public sealed class AgentReleaseOptions
{
    public const string SectionName = "Siem:Agent";

    /// <summary>Local manifest file (air-gapped sites). Takes precedence over <see cref="ReleaseManifestUrl"/>.</summary>
    public string? ReleaseManifestPath { get; set; }

    /// <summary>HTTPS URL of a release's agent-manifest.json, fetched once on first use.</summary>
    public string? ReleaseManifestUrl { get; set; }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>
/// Boot-time hard caps enforced on runtime Sigma logsource routing edits.
/// </summary>
public sealed class SigmaEngineConfigLimitsDto
{
    public int MaxLogsourceAliases { get; set; }
    public int MaxGlobalBucketProducts { get; set; }
    public int MaxLogsourceValueLength { get; set; }
}

/// <summary>
/// Current runtime Sigma engine logsource routing configuration, active hard caps, and provenance metadata.
/// </summary>
public sealed class SigmaEngineConfigResponse
{
    public Dictionary<string, string> LogsourceAliases { get; set; } = new();
    public List<string> GlobalBucketProducts { get; set; } = new();
    public List<string> BuiltInGlobalBucketProducts { get; set; } = new();
    public SigmaEngineConfigLimitsDto Limits { get; set; } = new();
    public string Source { get; set; } = "defaults";
    public DateTimeOffset? UpdatedAtUtc { get; set; }
    public string? UpdatedBy { get; set; }
}

/// <summary>
/// Administrator request to update the runtime Sigma logsource alias map and/or extra global-bucket products.
/// </summary>
public sealed class UpdateSigmaEngineConfigRequest
{
    public Dictionary<string, string>? LogsourceAliases { get; set; }
    public List<string>? GlobalBucketProducts { get; set; }
}

/// <summary>
/// Portable JSON export format for runtime Sigma logsource routing configuration.
/// </summary>
public sealed class SigmaEngineConfigExportDto
{
    public int SchemaVersion { get; set; } = 1;
    public DateTimeOffset ExportedAtUtc { get; set; }
    public Dictionary<string, string> LogsourceAliases { get; set; } = new();
    public List<string> GlobalBucketProducts { get; set; } = new();
}

/// <summary>
/// Validated JSON import payload for runtime Sigma logsource routing configuration (all-or-nothing).
/// </summary>
public sealed class ImportSigmaEngineConfigRequest
{
    public int? SchemaVersion { get; set; }
    public Dictionary<string, string>? LogsourceAliases { get; set; }
    public List<string>? GlobalBucketProducts { get; set; }
}

/// <summary>
/// Result of an applied runtime Sigma engine configuration update or import, including its audit summary.
/// </summary>
public sealed class SigmaEngineConfigUpdateResult
{
    public SigmaEngineConfigResponse Config { get; set; } = new();
    public string AuditSummary { get; set; } = string.Empty;
}

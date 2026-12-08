// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Siem.Domain.Authorization;

namespace Tum.Siem.Domain.Entities.Identity;

public static class ReadOnlyTelemetryScopes
{
    public static readonly IReadOnlySet<string> AllowedScopes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        SiemPermissions.LogsRead,
        SiemPermissions.RadarRead,
        SiemPermissions.AlertsRead,
        SiemPermissions.AgentsRead
    };

    public static readonly string[] DefaultScopes =
    [
        SiemPermissions.LogsRead,
        SiemPermissions.RadarRead
    ];
}

public sealed record ReadOnlyApiKeyDto
{
    public string KeyId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string KeyPrefix { get; init; } = string.Empty;
    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();
    public string CreatedBy { get; init; } = string.Empty;
    public string TenantId { get; init; } = TenantIds.Default;
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset? ExpiresAtUtc { get; init; }
    public DateTimeOffset? LastUsedAtUtc { get; init; }
    public bool Revoked { get; init; }
}

public sealed record CreateReadOnlyApiKeyRequest
{
    public string Name { get; init; } = string.Empty;
    public IReadOnlyList<string>? Scopes { get; init; }
    public int? ExpiresInDays { get; init; }
}

public sealed record CreateReadOnlyApiKeyResponse
{
    public ReadOnlyApiKeyDto Key { get; init; } = new();
    public string PlaintextKey { get; init; } = string.Empty;
}

public sealed record ReadOnlyApiKeyPrincipal
{
    public string KeyId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();
    public string TenantId { get; init; } = TenantIds.Default;
}

public sealed record PersonalViewPresetDto
{
    public string PresetId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string ViewType { get; init; } = "explorer";
    public string Query { get; init; } = "*";
    public string TimeRange { get; init; } = "24h";
    public IReadOnlyList<string> Columns { get; init; } = Array.Empty<string>();
    public string GraphMode { get; init; } = "kill-chain";
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record SavePersonalViewPresetRequest
{
    public string? PresetId { get; init; }
    public string Name { get; init; } = string.Empty;
    public string? ViewType { get; init; }
    public string? Query { get; init; }
    public string? TimeRange { get; init; }
    public IReadOnlyList<string>? Columns { get; init; }
    public string? GraphMode { get; init; }
}

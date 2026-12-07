// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Text.RegularExpressions;

namespace Tum.Siem.Domain.Entities.Identity;

/// <summary>
/// Tenant ids. Each tenant gets its own stores (its own WORM ledger directory first); "default" is the platform
/// tenant: existing data, background listeners, and the only tenant whose admins manage other tenants.
/// </summary>
public static class TenantIds
{
    public const string Default = "default";

    /// <summary>Lowercase letters, digits and '-', 1-32 chars: safe as a directory, schema or table suffix.</summary>
    private static readonly Regex Valid = new("^[a-z0-9][a-z0-9-]{0,31}$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    public static bool IsValid(string? tenantId) => tenantId != null && Valid.IsMatch(tenantId);

    /// <summary>Blank becomes <see cref="Default"/>; anything else is trimmed and lower-cased (validate separately).</summary>
    public static string Normalize(string? tenantId) => string.IsNullOrWhiteSpace(tenantId) ? Default : tenantId.Trim().ToLowerInvariant();
}

/// <summary>
/// Runs code as a tenant outside an authenticated user request (e.g. an agent's events): the tenant context reads
/// this before the caller's claim. Flows with async code; ends when disposed.
/// </summary>
public static class TenantScope
{
    private static readonly System.Threading.AsyncLocal<string?> Ambient = new();

    public static string? Current => Ambient.Value;

    public static IDisposable Use(string tenantId)
    {
        string? previous = Ambient.Value;
        Ambient.Value = tenantId;
        return new Restore(previous);
    }

    private sealed class Restore : IDisposable
    {
        private readonly string? _previous;

        public Restore(string? previous) => _previous = previous;

        public void Dispose() => Ambient.Value = _previous;
    }
}

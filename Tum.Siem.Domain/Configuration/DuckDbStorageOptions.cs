// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Embedded DuckDB analytical projection, bound from <c>Siem:Storage:DuckDb</c>
/// (environment: <c>Siem__Storage__DuckDb__DatabasePath</c>, ...). Enabled only when <see cref="DatabasePath"/> is set.
/// Like ClickHouse it is fed from the sealed WORM ledger by the replicator, never per entry on the ingest path.
/// </summary>
public sealed class DuckDbStorageOptions
{
    public const string SectionName = "Siem:Storage:DuckDb";

    /// <summary>Database file; a relative path is resolved against the ledger storage directory.</summary>
    public string? DatabasePath { get; set; }

    public string Table { get; set; } = "tum_security_logs";

    /// <summary>Ledger entries written to DuckDB per transaction.</summary>
    public int BatchSize { get; set; } = 2000;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(DatabasePath);

    /// <summary>Absolute database path (relative paths sit next to the ledger).</summary>
    public string ResolveDatabasePath(string storageDirectory)
        => Path.GetFullPath(Path.Combine(storageDirectory, DatabasePath!.Trim()));

    /// <summary>Checkpoint file for this destination: a different database or table starts a fresh, full replay.</summary>
    public string CheckpointFileName(string storageDirectory)
    {
        // Case kept: on Linux Events.duckdb and events.duckdb are different databases and must not share a position.
        string identity = $"{ResolveDatabasePath(storageDirectory)}|{Table}";
        string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(identity)));
        return $"duckdb-{hash[..12].ToLowerInvariant()}.checkpoint.json";
    }

    /// <exception cref="InvalidOperationException">Invalid configuration.</exception>
    public void Validate()
    {
        if (!IsConfigured)
        {
            return;
        }

        if (!Regex.IsMatch(Table, "^[A-Za-z_][A-Za-z0-9_]{0,127}$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)))
        {
            throw new InvalidOperationException($"{SectionName}:Table must match ^[A-Za-z_][A-Za-z0-9_]{{0,127}}$.");
        }

        if (BatchSize < 1)
        {
            throw new InvalidOperationException($"{SectionName}:BatchSize must be at least 1.");
        }
    }
}

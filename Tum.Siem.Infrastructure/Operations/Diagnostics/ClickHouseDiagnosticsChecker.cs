// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Tenancy;

namespace Tum.Siem.Infrastructure.Operations.Diagnostics;

/// <summary>
/// Diagnostic checks for ClickHouse columnar storage: connectivity, disk capacity from <c>system.disks</c>,
/// and table TTL parity with configured <c>RetentionDays</c> and <c>OtTelemetryRetentionDays</c> from <c>system.tables</c>.
/// </summary>
public sealed partial class ClickHouseDiagnosticsChecker
{
    public const string CategoryName = "clickhouse";
    private const int MaxResponseBytes = 2 * 1024 * 1024;

    private static readonly Regex IdentifierRegex = new(
        @"^[A-Za-z_][A-Za-z0-9_]{0,127}$",
        RegexOptions.NonBacktracking,
        TimeSpan.FromMilliseconds(100));

    /// <summary>
    /// A whole deletion rule whose interval can be checked: <c>timestamp + N days [DELETE]</c> or
    /// <c>toDateTime(timestamp) + N days [DELETE]</c> (the writers' form). Any other start point, such as
    /// <c>toStartOfMonth(timestamp)</c> or another column like <c>ingested_at</c>, changes when a row expires, so its
    /// interval alone proves nothing.
    /// </summary>
    private static readonly Regex DayDeleteRuleRegex = new(
        @"^(?:`?(?-i:timestamp)`?|toDateTime\(\s*`?(?-i:timestamp)`?\s*\))\s*\+\s*(?:INTERVAL\s+(\d{1,6})\s+DAY|toIntervalDay\(\s*(\d{1,6})\s*\))(?:\s+DELETE)?$",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    /// <summary>Rules that move or recompress rows and never delete them. Matched on the action part only, literals masked.</summary>
    private static readonly Regex NonDeletingRuleRegex = new(
        @"\s(?:TO\s+(?:DISK|VOLUME)\s+'|RECOMPRESS\s+CODEC\b)",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    /// <summary>A quoted literal or identifier, so keywords inside one are not read as the rule's action.</summary>
    private static readonly Regex QuotedRegex = new(
        @"'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`|""(?:[^""\\]|\\.)*""",
        RegexOptions.NonBacktracking,
        TimeSpan.FromMilliseconds(100));

    /// <summary>Where a rule's condition starts; anything after it is not the action.</summary>
    private static readonly Regex RuleConditionRegex = new(
        @"(?:WHERE|GROUP\s+BY)",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private readonly ClickHouseStorageOptions _options;
    private readonly DiagnosticsOptions _diagnosticsOptions;
    private readonly Func<HttpClient> _httpClientFactory;
    private readonly ITenantContext? _tenantContext;

    public ClickHouseDiagnosticsChecker(
        ClickHouseStorageOptions options,
        DiagnosticsOptions diagnosticsOptions,
        Func<HttpClient> httpClientFactory,
        ITenantContext? tenantContext = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _diagnosticsOptions = diagnosticsOptions ?? throw new ArgumentNullException(nameof(diagnosticsOptions));
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _tenantContext = tenantContext;
    }

    /// <summary>Set when the settings could not be bound at all; the options then hold defaults and say nothing.</summary>
    internal string? ConfigurationError { get; set; }

    public async Task<IReadOnlyList<DiagnosticCheckResult>> RunAsync(CancellationToken cancellationToken)
    {
        if (ConfigurationError != null)
        {
            return
            [
                new DiagnosticCheckResult
                {
                    Id = "clickhouse.connectivity",
                    Name = "ClickHouse Connectivity",
                    Category = CategoryName,
                    Status = DiagnosticStatus.Fail,
                    Message = $"ClickHouse configuration invalid: {ConfigurationError}",
                    Remediation = "Fix Siem:Storage:ClickHouse settings so every value has the expected type."
                }
            ];
        }

        if (!_options.IsConfigured)
        {
            return
            [
                new DiagnosticCheckResult
                {
                    Id = "clickhouse.connectivity",
                    Name = "ClickHouse Connectivity",
                    Category = CategoryName,
                    Status = DiagnosticStatus.Skipped,
                    Message = "ClickHouse columnar storage is not configured; using in-memory recent query store.",
                    Remediation = "Set Siem:Storage:ClickHouse:Endpoint to enable ClickHouse columnar storage."
                }
            ];
        }

        string safeEndpoint = SanitizeEndpoint(_options.Endpoint);
        try
        {
            _options.Validate();
        }
        catch (InvalidOperationException ex)
        {
            return
            [
                new DiagnosticCheckResult
                {
                    Id = "clickhouse.connectivity",
                    Name = "ClickHouse Connectivity",
                    Category = CategoryName,
                    Status = DiagnosticStatus.Fail,
                    Message = $"ClickHouse configuration invalid for '{safeEndpoint}': {ex.Message}",
                    Remediation = "Fix Siem:Storage:ClickHouse settings (use https:// or set AllowInsecureTransport=true on private networks)."
                }
            ];
        }

        var results = new List<DiagnosticCheckResult>(3);
        TimeSpan timeout = TimeSpan.FromSeconds(Math.Clamp(_diagnosticsOptions.ProbeTimeoutSeconds, 1, 30));

        // 1. Connectivity
        var connResult = await CheckConnectivityAsync(safeEndpoint, timeout, cancellationToken).ConfigureAwait(false);
        results.Add(connResult);
        if (connResult.Status == DiagnosticStatus.Fail)
        {
            return results;
        }

        // 2. Disk usage (system.disks)
        results.Add(await CheckDisksAsync(timeout, cancellationToken).ConfigureAwait(false));

        // 3. Table TTL parity (system.tables)
        results.Add(await CheckTableTtlAsync(timeout, cancellationToken).ConfigureAwait(false));

        return results;
    }

    private async Task<DiagnosticCheckResult> CheckConnectivityAsync(
        string safeEndpoint,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            string body = await QueryReadOnlyAsync("SELECT 1 FORMAT TabSeparated", timeout, cancellationToken).ConfigureAwait(false);
            sw.Stop();
            if (body.Trim() == "1")
            {
                return new DiagnosticCheckResult
                {
                    Id = "clickhouse.connectivity",
                    Name = "ClickHouse Connectivity",
                    Category = CategoryName,
                    Status = DiagnosticStatus.Pass,
                    Message = $"Connected to ClickHouse at {safeEndpoint} (database '{_options.Database}').",
                    DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                    Details = new Dictionary<string, string>
                    {
                        ["endpoint"] = safeEndpoint,
                        ["database"] = _options.Database
                    }
                };
            }

            return new DiagnosticCheckResult
            {
                Id = "clickhouse.connectivity",
                Name = "ClickHouse Connectivity",
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"ClickHouse at {safeEndpoint} returned an unexpected health probe response.",
                Remediation = "Verify the ClickHouse HTTP endpoint and credentials in Siem:Storage:ClickHouse.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            string reason = ex is OperationCanceledException ? $"timed out after {timeout.TotalSeconds:F0}s" : ex.GetType().Name;
            return new DiagnosticCheckResult
            {
                Id = "clickhouse.connectivity",
                Name = "ClickHouse Connectivity",
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"ClickHouse at {safeEndpoint} is unreachable ({reason}).",
                Remediation = "Verify the ClickHouse container/service is running, reachable on port 8123/8443, and credentials are valid.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = new Dictionary<string, string>
                {
                    ["endpoint"] = safeEndpoint
                }
            };
        }
    }

    private async Task<DiagnosticCheckResult> CheckDisksAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            string body = await QueryReadOnlyAsync(
                "SELECT name, path, free_space, total_space FROM system.disks FORMAT JSONEachRow",
                timeout,
                cancellationToken).ConfigureAwait(false);
            sw.Stop();

            var allDisks = ParseDiskRows(body);
            var disks = allDisks.FindAll(d => d.Measurable);
            int unmeasurable = allDisks.Count - disks.Count;
            if (allDisks.Count > 0 && disks.Count == 0)
            {
                return new DiagnosticCheckResult
                {
                    Id = "clickhouse.disk",
                    Name = "ClickHouse Disk Capacity",
                    Category = CategoryName,
                    Status = DiagnosticStatus.Warn,
                    Message = "ClickHouse system.disks reported no disk with a valid capacity measurement (zero or unlimited total_space); usage cannot be verified.",
                    Remediation = "Check the ClickHouse disk configuration (a broken disk reports zero capacity; object-storage disks report unlimited capacity) and monitor storage capacity outside ClickHouse.",
                    DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                    Details = new Dictionary<string, string>
                    {
                        ["diskCount"] = allDisks.Count.ToString(CultureInfo.InvariantCulture),
                        ["unmeasurableDiskCount"] = unmeasurable.ToString(CultureInfo.InvariantCulture)
                    }
                };
            }

            if (disks.Count == 0)
            {
                return new DiagnosticCheckResult
                {
                    Id = "clickhouse.disk",
                    Name = "ClickHouse Disk Capacity",
                    Category = CategoryName,
                    Status = DiagnosticStatus.Warn,
                    Message = "ClickHouse system.disks returned no disk rows.",
                    Remediation = "Grant SELECT on system.disks to the configured ClickHouse user to monitor storage capacity.",
                    DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
                };
            }

            double warnPct = Math.Clamp(_diagnosticsOptions.ClickHouseDiskWarnPercent, 1.0, 99.0);
            double failPct = Math.Clamp(_diagnosticsOptions.ClickHouseDiskFailPercent, warnPct, 100.0);

            DiskRow worst = disks[0];
            foreach (var d in disks)
            {
                if (d.UsedPercentExact > worst.UsedPercentExact)
                {
                    worst = d;
                }
            }

            // Thresholds apply to the exact usage; UsedPercent is rounded for display only (89.96% must not read as 90%).
            // Decimal, not binary floating point: 58 of 100 bytes used is exactly 58%, not 57.99999999999999%.
            decimal usedExact = worst.UsedPercentExact;
            string status = usedExact >= (decimal)failPct
                ? DiagnosticStatus.Fail
                : usedExact >= (decimal)warnPct
                    ? DiagnosticStatus.Warn
                    : DiagnosticStatus.Pass;

            string? remediation = status switch
            {
                DiagnosticStatus.Fail => "ClickHouse storage is critically full. Expand the data volume or verify TTL pruning is running.",
                DiagnosticStatus.Warn => "ClickHouse storage is above warning threshold. Plan volume expansion before ingestion stalls.",
                _ => null
            };

            string freeGiB = FormatGiB(worst.FreeSpace);
            string usedGiB = FormatGiB(worst.UsedSpace);
            string totalGiB = FormatGiB(worst.TotalSpace);

            return new DiagnosticCheckResult
            {
                Id = "clickhouse.disk",
                Name = "ClickHouse Disk Capacity",
                Category = CategoryName,
                Status = status,
                Message = $"Disk '{worst.Name}' ({worst.Path}): {usedGiB} used / {totalGiB} total ({worst.UsedPercent:F1}% used, {freeGiB} free).",
                Remediation = remediation,
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = new Dictionary<string, string>
                {
                    ["diskCount"] = allDisks.Count.ToString(CultureInfo.InvariantCulture),
                    ["unmeasurableDiskCount"] = unmeasurable.ToString(CultureInfo.InvariantCulture),
                    ["diskName"] = worst.Name,
                    ["dataPath"] = worst.Path,
                    ["freeBytes"] = worst.FreeSpace.ToString(CultureInfo.InvariantCulture),
                    ["usedBytes"] = worst.UsedSpace.ToString(CultureInfo.InvariantCulture),
                    ["totalBytes"] = worst.TotalSpace.ToString(CultureInfo.InvariantCulture),
                    ["usedPercent"] = worst.UsedPercent.ToString("F1", CultureInfo.InvariantCulture)
                }
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "clickhouse.disk",
                Name = "ClickHouse Disk Capacity",
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"Failed to inspect ClickHouse system.disks ({ex.GetType().Name}).",
                Remediation = "Verify the ClickHouse user has read access to system.disks.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }
    }

    private async Task<DiagnosticCheckResult> CheckTableTtlAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            string database = _options.Database;
            string tenantId = _tenantContext?.TenantId ?? TenantIds.Default;
            string logTable = tenantId == TenantIds.Default
                ? _options.Table
                : TenantClickHouse.TableName(_options.Table, tenantId);
            string otTable = ClickHouseOtTelemetryStore.TableFor(tenantId);

            if (!IdentifierRegex.IsMatch(database) || !IdentifierRegex.IsMatch(logTable) || !IdentifierRegex.IsMatch(otTable))
            {
                return new DiagnosticCheckResult
                {
                    Id = "clickhouse.ttl",
                    Name = "ClickHouse Table TTL Parity",
                    Category = CategoryName,
                    Status = DiagnosticStatus.Fail,
                    Message = "Configured ClickHouse database or table identifier is invalid.",
                    Remediation = "Use plain alphanumeric/underscore identifiers in Siem:Storage:ClickHouse:Database and Table.",
                    DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
                };
            }

            string sql = $"SELECT name, create_table_query FROM system.tables WHERE database = '{database}' AND name IN ('{logTable}', '{otTable}') FORMAT JSONEachRow";
            string body = await QueryReadOnlyAsync(sql, timeout, cancellationToken).ConfigureAwait(false);
            sw.Stop();

            var tables = ParseTableCreateQueries(body);
            int expectedLogDays = _options.RetentionDays > 0 ? Math.Max(90, _options.RetentionDays) : 0;
            int expectedOtDays = _options.OtTelemetryRetentionDays > 0 ? _options.OtTelemetryRetentionDays : 90;

            var issues = new List<string>();
            var remediations = new List<string>();
            var details = new Dictionary<string, string>
            {
                ["database"] = database,
                ["logTable"] = logTable,
                ["configuredRetentionDays"] = expectedLogDays.ToString(CultureInfo.InvariantCulture),
                ["otTable"] = otTable,
                ["configuredOtRetentionDays"] = expectedOtDays.ToString(CultureInfo.InvariantCulture)
            };

            bool hasFailure = false;
            bool hasWarning = false;

            if (!tables.TryGetValue(logTable, out string? logCreateSql))
            {
                hasWarning = true;
                details["actualLogTtlDays"] = "table_missing";
                issues.Add($"log table '{database}.{logTable}' does not exist yet");
                remediations.Add("Wait for the replicator to create the table on first batch or run schema provisioning.");
            }
            else
            {
                bool logVerifiable = TryParseDeleteTtlDays(logCreateSql, out int? actualLogDays);
                details["actualLogTtlDays"] = logVerifiable ? actualLogDays?.ToString(CultureInfo.InvariantCulture) ?? "none" : "unverifiable";

                if (!logVerifiable)
                {
                    hasFailure = true;
                    issues.Add($"'{database}.{logTable}' has a deletion TTL whose interval or condition cannot be verified");
                    remediations.Add($"Inspect SHOW CREATE TABLE {database}.{logTable}; use one unconditional day-interval DELETE rule, or none.");
                }
                else if (expectedLogDays == 0)
                {
                    if (actualLogDays.HasValue)
                    {
                        hasFailure = true;
                        issues.Add($"'{database}.{logTable}' has TTL {actualLogDays.Value}d but RetentionDays is 0 (disabled)");
                        remediations.Add($"Inspect SHOW CREATE TABLE {database}.{logTable} and drop only the deletion rule (REMOVE TTL clears the whole TTL clause, including any TO VOLUME or recompression rules); use ALTER TABLE {database}.{logTable} REMOVE TTL only when no other TTL rule must remain, or update RetentionDays.");
                    }
                }
                else if (actualLogDays != expectedLogDays)
                {
                    hasFailure = true;
                    string actualText = actualLogDays.HasValue ? $"{actualLogDays.Value}d" : "none";
                    issues.Add($"'{database}.{logTable}' TTL is {actualText} (expected {expectedLogDays}d)");
                    remediations.Add($"Inspect SHOW CREATE TABLE {database}.{logTable} first: MODIFY TTL replaces the whole TTL clause, so keep any TO VOLUME or recompression rules in the new definition. If the deletion rule is the only TTL rule, run ALTER TABLE {database}.{logTable} MODIFY TTL toDateTime(timestamp) + INTERVAL {expectedLogDays} DAY DELETE.");
                }
            }

            if (tables.TryGetValue(otTable, out string? otCreateSql))
            {
                bool otVerifiable = TryParseDeleteTtlDays(otCreateSql, out int? actualOtDays);
                details["actualOtTtlDays"] = otVerifiable ? actualOtDays?.ToString(CultureInfo.InvariantCulture) ?? "none" : "unverifiable";

                if (!otVerifiable)
                {
                    hasFailure = true;
                    issues.Add($"'{database}.{otTable}' has a deletion TTL whose interval or condition cannot be verified");
                    remediations.Add($"Inspect SHOW CREATE TABLE {database}.{otTable}; use one unconditional day-interval DELETE rule.");
                }
                else if (actualOtDays != expectedOtDays)
                {
                    hasFailure = true;
                    string actualText = actualOtDays.HasValue ? $"{actualOtDays.Value}d" : "none";
                    issues.Add($"'{database}.{otTable}' TTL is {actualText} (expected {expectedOtDays}d)");
                    remediations.Add($"Inspect SHOW CREATE TABLE {database}.{otTable} first: MODIFY TTL replaces the whole TTL clause, so keep any TO VOLUME or recompression rules in the new definition. If the deletion rule is the only TTL rule, run ALTER TABLE {database}.{otTable} MODIFY TTL toDateTime(timestamp) + INTERVAL {expectedOtDays} DAY.");
                }
            }
            else
            {
                details["actualOtTtlDays"] = "table_not_created";
            }

            string status = hasFailure ? DiagnosticStatus.Fail : hasWarning ? DiagnosticStatus.Warn : DiagnosticStatus.Pass;
            string message = status == DiagnosticStatus.Pass
                ? $"Table TTL matches configuration ({logTable}: {(expectedLogDays > 0 ? $"{expectedLogDays}d" : "disabled")}" +
                  (tables.ContainsKey(otTable) ? $", {otTable}: {expectedOtDays}d)." : ").")
                : "ClickHouse TTL mismatch: " + string.Join("; ", issues) + ".";

            return new DiagnosticCheckResult
            {
                Id = "clickhouse.ttl",
                Name = "ClickHouse Table TTL Parity",
                Category = CategoryName,
                Status = status,
                Message = message,
                Remediation = remediations.Count > 0 ? string.Join(" ", remediations) : null,
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "clickhouse.ttl",
                Name = "ClickHouse Table TTL Parity",
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"Failed to inspect ClickHouse table TTL from system.tables ({ex.GetType().Name}).",
                Remediation = "Verify the ClickHouse user has read access to system.tables.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }
    }

    /// <summary>The day interval of the table's deletion TTL, or <c>null</c> when there is none or it cannot be verified.</summary>
    public static int? ParseTtlDays(string? createTableQuery)
        => TryParseDeleteTtlDays(createTableQuery, out int? days) ? days : null;

    /// <summary>
    /// Reads the table-level deletion TTL of a <c>CREATE TABLE</c> query. Returns <c>false</c> when a rule may delete
    /// rows but its interval or condition cannot be verified; <paramref name="days"/> is <c>null</c> when no rule deletes.
    /// </summary>
    public static bool TryParseDeleteTtlDays(string? createTableQuery, out int? days)
        => TryParseDeleteTtlDays(createTableQuery, out days, null);

    /// <summary>Parse core; <paramref name="beforeRule"/> is a test seam run before each rule is inspected. A regex timeout is "unverifiable", never an exception.</summary>
    internal static bool TryParseDeleteTtlDays(string? createTableQuery, out int? days, Action<string>? beforeRule)
    {
        days = null;
        try
        {
            foreach (string rule in TableTtlRules(createTableQuery ?? string.Empty))
            {
                beforeRule?.Invoke(rule);
                if (IsNonDeletingRule(rule))
                {
                    continue;
                }

                Match match = DayDeleteRuleRegex.Match(rule);
                if (!match.Success || days.HasValue)
                {
                    days = null;
                    return false;
                }

                string raw = match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value;
                days = int.Parse(raw, NumberStyles.None, CultureInfo.InvariantCulture);
            }

            return true;
        }
        catch (RegexMatchTimeoutException)
        {
            days = null;
            return false;
        }
    }

    /// <summary>True only when the rule's own action moves or recompresses rows; a keyword in a literal or condition does not count.</summary>
    private static bool IsNonDeletingRule(string rule)
    {
        string masked = QuotedRegex.Replace(rule, m => m.Value[0] + string.Empty + m.Value[0]);
        Match condition = RuleConditionRegex.Match(masked);
        return NonDeletingRuleRegex.IsMatch(condition.Success ? masked[..condition.Index] : masked);
    }

    /// <summary>
    /// Splits the table-level TTL clause into rules. Only text outside parentheses and quotes counts, so column TTLs
    /// (inside the column list) and literals are ignored; the clause ends at <c>SETTINGS</c> or <c>COMMENT</c>.
    /// </summary>
    private static List<string> TableTtlRules(string sql)
    {
        var rules = new List<string>();
        int depth = 0;
        int start = -1;
        for (int i = 0; i < sql.Length; i++)
        {
            char c = sql[i];
            if (c is '\'' or '`' or '"')
            {
                for (i++; i < sql.Length && sql[i] != c; i++)
                {
                    if (sql[i] == '\\')
                    {
                        i++;
                    }
                }
            }
            else if (c == '(')
            {
                depth++;
            }
            else if (c == ')')
            {
                depth--;
            }
            else if (depth == 0 && start < 0 && IsKeywordAt(sql, i, "TTL"))
            {
                start = i + 3;
                i += 2;
            }
            else if (depth == 0 && start >= 0 && (IsKeywordAt(sql, i, "SETTINGS") || IsKeywordAt(sql, i, "COMMENT")))
            {
                rules.Add(sql[start..i].Trim());
                return rules;
            }
            else if (depth == 0 && start >= 0 && c == ',')
            {
                rules.Add(sql[start..i].Trim());
                start = i + 1;
            }
        }

        if (start >= 0)
        {
            rules.Add(sql[start..].Trim());
        }

        return rules;
    }

    private static bool IsKeywordAt(string sql, int index, string keyword)
        => string.Compare(sql, index, keyword, 0, keyword.Length, StringComparison.OrdinalIgnoreCase) == 0 &&
           (index == 0 || !IsWordChar(sql[index - 1])) &&
           (index + keyword.Length >= sql.Length || !IsWordChar(sql[index + keyword.Length]));

    private static bool IsWordChar(char c) => char.IsLetterOrDigit(c) || c == '_';

    private async Task<string> QueryReadOnlyAsync(string sql, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);

        string url = $"{_options.Endpoint!.Trim().TrimEnd('/')}/?readonly=1&cancel_http_readonly_queries_on_client_close=1";
        using var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(sql, Encoding.UTF8, "text/plain")
        };

        if (!string.IsNullOrEmpty(_options.Username) || !string.IsNullOrEmpty(_options.Password))
        {
            byte[] authBytes = Encoding.UTF8.GetBytes($"{_options.Username}:{_options.Password}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(authBytes));
        }

        HttpClient client = _httpClientFactory();
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        await using Stream stream = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cts.Token).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > MaxResponseBytes)
            {
                throw new InvalidDataException("ClickHouse diagnostic response exceeded size limit.");
            }

            await ms.WriteAsync(buffer.AsMemory(0, read), cts.Token).ConfigureAwait(false);
        }

        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static string SanitizeEndpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return "(unset)";
        }

        if (Uri.TryCreate(endpoint.Trim(), UriKind.Absolute, out var uri))
        {
            return $"{uri.Scheme}://{uri.Host}{(uri.IsDefaultPort ? string.Empty : ":" + uri.Port)}";
        }

        return "(invalid-uri)";
    }

    private static string FormatGiB(long bytes)
    {
        double gib = bytes / (1024.0 * 1024.0 * 1024.0);
        return $"{gib.ToString("F2", CultureInfo.InvariantCulture)} GiB";
    }

    private sealed record DiskRow(string Name, string Path, long FreeSpace, long TotalSpace, bool Measurable = true)
    {
        public long UsedSpace => Math.Max(0, TotalSpace - FreeSpace);
        public double UsedFraction => TotalSpace > 0 ? (double)UsedSpace / TotalSpace : 0.0;
        public double UsedPercent => Math.Round(UsedFraction * 100.0, 1);
        public decimal UsedPercentExact => TotalSpace > 0 ? (decimal)UsedSpace * 100m / TotalSpace : 0m;
    }

    private static List<DiskRow> ParseDiskRows(string jsonEachRow)
    {
        var result = new List<DiskRow>();
        foreach (string rawLine in jsonEachRow.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            using var doc = JsonDocument.Parse(rawLine);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var root = doc.RootElement;
            string name = root.TryGetProperty("name", out var nameProp) ? nameProp.GetString() ?? "default" : "default";
            string path = root.TryGetProperty("path", out var pathProp) ? pathProp.GetString() ?? string.Empty : string.Empty;
            // ClickHouse reports UInt64: zero for a broken disk, UInt64.MaxValue for unlimited object storage.
            // Neither yields a usage percentage, so such rows are flagged instead of counted as 0% used.
            ulong freeSpace = ReadUInt64(root, "free_space");
            ulong totalSpace = ReadUInt64(root, "total_space");
            bool measurable = totalSpace > 0 && totalSpace <= long.MaxValue;
            result.Add(measurable
                ? new DiskRow(name, path, (long)Math.Min(freeSpace, totalSpace), (long)totalSpace)
                : new DiskRow(name, path, 0, 0, Measurable: false));
        }

        return result;
    }

    private static Dictionary<string, string> ParseTableCreateQueries(string jsonEachRow)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string rawLine in jsonEachRow.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            using var doc = JsonDocument.Parse(rawLine);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var root = doc.RootElement;
            string? name = root.TryGetProperty("name", out var nameProp) ? nameProp.GetString() : null;
            string? createQuery = root.TryGetProperty("create_table_query", out var queryProp) ? queryProp.GetString() : null;
            if (!string.IsNullOrWhiteSpace(name) && createQuery != null)
            {
                result[name] = createQuery;
            }
        }

        return result;
    }

    private static ulong ReadUInt64(JsonElement obj, string propertyName)
    {
        if (!obj.TryGetProperty(propertyName, out var prop))
        {
            return 0;
        }

        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetUInt64(out ulong numeric))
        {
            return numeric;
        }

        if (prop.ValueKind == JsonValueKind.String &&
            ulong.TryParse(prop.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out ulong parsed))
        {
            return parsed;
        }

        return 0;
    }
}

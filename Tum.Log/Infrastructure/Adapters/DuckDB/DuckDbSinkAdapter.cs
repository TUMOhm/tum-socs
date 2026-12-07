// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using DuckDB.NET.Data;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Adapters.DuckDB
{
    /// <summary>
    /// Embedded Columnar Storage Adapter streaming audit and threat telemetry to DuckDB.
    /// Supports both native embedded DuckDB execution via <see cref="DuckDBConnection"/>
    /// and custom command execution delegates via <see cref="DuckDbSinkOptions.CustomCommandExecutor"/>.
    /// </summary>
    public class DuckDbSinkAdapter : IColumnarSinkAdapter
    {
        private static readonly Regex ValidTableNameRegex = new(
            @"^[A-Za-z_][A-Za-z0-9_]{0,127}$",
            RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(100));

        private readonly DuckDbSinkOptions _options;
        private readonly ILogger<DuckDbSinkAdapter> _logger;
        private readonly SemaphoreSlim _lock = new(1, 1);
        private DuckDBConnection? _connection;
        private bool _isInitialized;
        private bool _disposed;

        /// <inheritdoc />
        public StorageSinkType SinkType => StorageSinkType.DuckDbEmbedded;

        /// <inheritdoc />
        public bool IsEnabled => _options.IsEnabled;

        /// <summary>
        /// Initializes a new instance of the <see cref="DuckDbSinkAdapter"/> class.
        /// </summary>
        /// <param name="options">Configuration options.</param>
        /// <param name="logger">Optional logger instance.</param>
        public DuckDbSinkAdapter(
            DuckDbSinkOptions? options = null,
            ILogger<DuckDbSinkAdapter>? logger = null)
        {
            _options = options ?? new DuckDbSinkOptions();
            _logger = logger ?? NullLogger<DuckDbSinkAdapter>.Instance;
        }

        /// <inheritdoc />
        public async Task InitializeAsync(CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (!_options.IsEnabled || _isInitialized)
            {
                return;
            }

            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (_isInitialized)
                {
                    return;
                }

                await InitializeLockedAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to initialize DuckDB schema: {Message}", ex.Message);
                throw;
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <summary>Maximum number of events accepted in a single batch operation.</summary>
        public const int MaxBatchSize = 100_000;

        /// <inheritdoc />
        public async Task<int> IngestBatchAsync(IReadOnlyList<TumLogEntry> batch, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (batch == null || batch.Count == 0 || !_options.IsEnabled)
            {
                return 0;
            }

            if (batch.Count > MaxBatchSize)
            {
                throw new ArgumentOutOfRangeException(nameof(batch), batch.Count,
                    $"Batch size {batch.Count} exceeds maximum allowed ({MaxBatchSize}).");
            }

            if (_options.CustomCommandExecutor != null)
            {
                string insertSql = FormatBatchInsertSql(batch);
                await _options.CustomCommandExecutor(insertSql, cancellationToken).ConfigureAwait(false);
                return batch.Count;
            }

            ValidateNativeDatabasePath();
            ValidateTableName();

            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (!_isInitialized || _connection == null)
                {
                    await InitializeLockedAsync(cancellationToken).ConfigureAwait(false);
                }

                return await IngestBatchNativeLockedAsync(batch, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <inheritdoc />
        public async Task TruncateAsync(CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_options.IsEnabled)
            {
                return;
            }

            string sql = GetTruncateSql();
            if (_options.CustomCommandExecutor != null)
            {
                await _options.CustomCommandExecutor(sql, cancellationToken).ConfigureAwait(false);
                return;
            }

            ValidateNativeDatabasePath();
            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (!_isInitialized || _connection == null)
                {
                    await InitializeLockedAsync(cancellationToken).ConfigureAwait(false);
                }

                using var command = _connection!.CreateCommand();
                command.CommandText = sql;
                await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <inheritdoc />
        public string GetSchemaDefinitionSql()
        {
            ValidateTableName();

            return $@"CREATE TABLE IF NOT EXISTS {_options.TableName} (
    log_id VARCHAR PRIMARY KEY,
    timestamp TIMESTAMP WITH TIME ZONE,
    event_name VARCHAR,
    category VARCHAR,
    severity VARCHAR,
    application_name VARCHAR,
    environment VARCHAR,
    user_id VARCHAR,
    client_ip VARCHAR,
    request_path VARCHAR,
    http_method VARCHAR,
    status_code INTEGER,
    execution_duration_ms DOUBLE,
    payload_sanitized VARCHAR,
    pii_redacted_count INTEGER,
    tamper_proof_hash VARCHAR(64),
    previous_entry_hash VARCHAR(64),
    merkle_root VARCHAR(64),
    correlation_id VARCHAR,
    standard_action VARCHAR,
    defense_mode VARCHAR,
    compliance_flags BIGINT
);";
        }

        /// <summary>
        /// Formats a batch of log entries into a multi-row DuckDB SQL INSERT statement.
        /// </summary>
        /// <param name="batch">Entries to insert.</param>
        /// <returns>SQL INSERT statement.</returns>
        public string FormatBatchInsertSql(IReadOnlyList<TumLogEntry> batch)
        {
            ArgumentNullException.ThrowIfNull(batch);
            int count = batch.Count;
            if (count > MaxBatchSize)
            {
                throw new ArgumentOutOfRangeException(nameof(batch), count,
                    $"Batch size {count} exceeds maximum allowed ({MaxBatchSize}).");
            }

            ValidateTableName();

            var sb = new StringBuilder(count * 256);
            sb.Append($"INSERT OR IGNORE INTO {_options.TableName} VALUES ");

            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    sb.Append(", ");
                }

                var e = batch[i];
                sb.Append('(');
                sb.Append(SqlEscape(e.LogId)).Append(", ");
                sb.Append('\'').Append(e.TimestampUtc.ToString("yyyy-MM-dd HH:mm:ss.fffzzz", CultureInfo.InvariantCulture)).Append("', ");
                sb.Append(SqlEscape(e.EventName)).Append(", ");
                sb.Append(SqlEscape(e.Category.ToString())).Append(", ");
                sb.Append(SqlEscape(e.Severity)).Append(", ");
                sb.Append(SqlEscape(e.ApplicationName)).Append(", ");
                sb.Append(SqlEscape(e.Environment)).Append(", ");
                sb.Append(SqlNullableEscape(e.UserId)).Append(", ");
                sb.Append(SqlEscape(e.ClientIp)).Append(", ");
                sb.Append(SqlNullableEscape(e.RequestPath)).Append(", ");
                sb.Append(SqlNullableEscape(e.HttpMethod)).Append(", ");
                sb.Append(e.StatusCode?.ToString(CultureInfo.InvariantCulture) ?? "NULL").Append(", ");
                sb.Append(e.ExecutionDurationMs.ToString("F3", CultureInfo.InvariantCulture)).Append(", ");
                sb.Append(SqlEscape(e.PayloadSanitized)).Append(", ");
                sb.Append(e.PiiRedactedCount.ToString(CultureInfo.InvariantCulture)).Append(", ");
                sb.Append(SqlEscape(e.TamperProofHash)).Append(", ");
                sb.Append(SqlEscape(e.PreviousEntryHash)).Append(", ");
                sb.Append(SqlEscape(e.MerkleRoot)).Append(", ");
                sb.Append(SqlEscape(e.CorrelationId)).Append(", ");
                sb.Append(SqlEscape(e.StandardAction)).Append(", ");
                sb.Append(SqlEscape(e.DefenseModeApplied.ToString())).Append(", ");
                sb.Append(((long)e.ComplianceFlags).ToString(CultureInfo.InvariantCulture));
                sb.Append(')');
            }

            sb.Append(';');
            return sb.ToString();
        }

        private async Task InitializeLockedAsync(CancellationToken cancellationToken)
        {
            ValidateTableName();

            if (_options.CustomCommandExecutor != null)
            {
                if (_options.AutoCreateSchema)
                {
                    string ddl = GetSchemaDefinitionSql();
                    await _options.CustomCommandExecutor(ddl, cancellationToken).ConfigureAwait(false);
                    _logger.LogInformation("DuckDB table '{TableName}' schema initialized successfully via custom executor", _options.TableName);
                }

                _isInitialized = true;
                return;
            }

            ValidateNativeDatabasePath();

            string dbPath = _options.DatabasePath.Trim();
            if (!IsInMemoryDatabasePath(dbPath))
            {
                string? directory = Path.GetDirectoryName(dbPath);
                if (!string.IsNullOrWhiteSpace(directory) && !Directory.Exists(directory))
                {
                    Directory.CreateDirectory(directory);
                }
            }

            var connection = new DuckDBConnection($"Data Source={dbPath}");
            try
            {
                await connection.OpenAsync(cancellationToken).ConfigureAwait(false);

                if (_options.AutoCreateSchema)
                {
                    using var command = connection.CreateCommand();
                    command.CommandText = GetSchemaDefinitionSql();
                    await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                    _logger.LogInformation(
                        "Native DuckDB table '{TableName}' schema initialized at '{DatabasePath}'",
                        _options.TableName,
                        dbPath);
                }

                _connection = connection;
                _isInitialized = true;
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        private async Task<int> IngestBatchNativeLockedAsync(
            IReadOnlyList<TumLogEntry> batch,
            CancellationToken cancellationToken)
        {
            if (_connection == null)
            {
                throw new InvalidOperationException("Native DuckDB connection is not initialized.");
            }

            int count = batch.Count;
            if (count > MaxBatchSize)
            {
                throw new ArgumentOutOfRangeException(nameof(batch), count,
                    $"Batch size {count} exceeds maximum allowed ({MaxBatchSize}).");
            }

            await using var transaction = await _connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                using var command = _connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText = GetParameterizedInsertSql();

                var pLogId = new DuckDBParameter();
                var pTimestamp = new DuckDBParameter();
                var pEventName = new DuckDBParameter();
                var pCategory = new DuckDBParameter();
                var pSeverity = new DuckDBParameter();
                var pAppName = new DuckDBParameter();
                var pEnvironment = new DuckDBParameter();
                var pUserId = new DuckDBParameter();
                var pClientIp = new DuckDBParameter();
                var pRequestPath = new DuckDBParameter();
                var pHttpMethod = new DuckDBParameter();
                var pStatusCode = new DuckDBParameter();
                var pDurationMs = new DuckDBParameter();
                var pPayload = new DuckDBParameter();
                var pPiiCount = new DuckDBParameter();
                var pTamperHash = new DuckDBParameter();
                var pPrevHash = new DuckDBParameter();
                var pMerkleRoot = new DuckDBParameter();
                var pCorrelationId = new DuckDBParameter();
                var pStandardAction = new DuckDBParameter();
                var pDefenseMode = new DuckDBParameter();
                var pComplianceFlags = new DuckDBParameter();

                command.Parameters.Add(pLogId);
                command.Parameters.Add(pTimestamp);
                command.Parameters.Add(pEventName);
                command.Parameters.Add(pCategory);
                command.Parameters.Add(pSeverity);
                command.Parameters.Add(pAppName);
                command.Parameters.Add(pEnvironment);
                command.Parameters.Add(pUserId);
                command.Parameters.Add(pClientIp);
                command.Parameters.Add(pRequestPath);
                command.Parameters.Add(pHttpMethod);
                command.Parameters.Add(pStatusCode);
                command.Parameters.Add(pDurationMs);
                command.Parameters.Add(pPayload);
                command.Parameters.Add(pPiiCount);
                command.Parameters.Add(pTamperHash);
                command.Parameters.Add(pPrevHash);
                command.Parameters.Add(pMerkleRoot);
                command.Parameters.Add(pCorrelationId);
                command.Parameters.Add(pStandardAction);
                command.Parameters.Add(pDefenseMode);
                command.Parameters.Add(pComplianceFlags);

                int inserted = 0;
                for (int i = 0; i < count; i++)
                {
                    var e = batch[i];
                    pLogId.Value = e.LogId ?? string.Empty;
                    pTimestamp.Value = e.TimestampUtc;
                    pEventName.Value = e.EventName ?? string.Empty;
                    pCategory.Value = e.Category.ToString();
                    pSeverity.Value = e.Severity ?? string.Empty;
                    pAppName.Value = e.ApplicationName ?? string.Empty;
                    pEnvironment.Value = e.Environment ?? string.Empty;
                    pUserId.Value = e.UserId != null ? e.UserId : DBNull.Value;
                    pClientIp.Value = e.ClientIp ?? string.Empty;
                    pRequestPath.Value = e.RequestPath != null ? e.RequestPath : DBNull.Value;
                    pHttpMethod.Value = e.HttpMethod != null ? e.HttpMethod : DBNull.Value;
                    pStatusCode.Value = e.StatusCode.HasValue ? e.StatusCode.Value : DBNull.Value;
                    pDurationMs.Value = e.ExecutionDurationMs;
                    pPayload.Value = e.PayloadSanitized ?? string.Empty;
                    pPiiCount.Value = e.PiiRedactedCount;
                    pTamperHash.Value = e.TamperProofHash ?? string.Empty;
                    pPrevHash.Value = e.PreviousEntryHash ?? string.Empty;
                    pMerkleRoot.Value = e.MerkleRoot ?? string.Empty;
                    pCorrelationId.Value = e.CorrelationId ?? string.Empty;
                    pStandardAction.Value = e.StandardAction ?? string.Empty;
                    pDefenseMode.Value = e.DefenseModeApplied.ToString();
                    pComplianceFlags.Value = (long)e.ComplianceFlags;

                    await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                    inserted++;
                }

                await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
                return inserted;
            }
            catch
            {
                try
                {
                    await transaction.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Preserve original ingestion exception
                }

                throw;
            }
        }

        private void ValidateNativeDatabasePath()
        {
            if (string.IsNullOrWhiteSpace(_options.DatabasePath))
            {
                _logger.LogError("DuckDB operation failed closed: DatabasePath is empty and no CustomCommandExecutor is configured.");
                throw new InvalidOperationException(
                    "DuckDB operation failed closed: DatabasePath must be configured when CustomCommandExecutor is not set.");
            }
        }

        private string GetTruncateSql()
        {
            ValidateTableName();
            return $"DELETE FROM {_options.TableName}";
        }

        private string GetParameterizedInsertSql()
        {
            ValidateTableName();
            return $@"INSERT OR IGNORE INTO {_options.TableName} (
    log_id, timestamp, event_name, category, severity, application_name, environment,
    user_id, client_ip, request_path, http_method, status_code, execution_duration_ms,
    payload_sanitized, pii_redacted_count, tamper_proof_hash, previous_entry_hash,
    merkle_root, correlation_id, standard_action, defense_mode, compliance_flags
) VALUES (
    $1, $2, $3, $4, $5, $6, $7,
    $8, $9, $10, $11, $12, $13,
    $14, $15, $16, $17,
    $18, $19, $20, $21, $22
);";
        }

        private void ValidateTableName()
        {
            if (string.IsNullOrWhiteSpace(_options.TableName) || !ValidTableNameRegex.IsMatch(_options.TableName))
            {
                throw new InvalidOperationException(
                    $"DuckDB table name '{_options.TableName}' is invalid. Allowed format: ^[A-Za-z_][A-Za-z0-9_]{{0,127}}$.");
            }
        }

        private static bool IsInMemoryDatabasePath(string path)
        {
            return string.Equals(path, ":memory:", StringComparison.OrdinalIgnoreCase) ||
                   path.StartsWith(":memory:", StringComparison.OrdinalIgnoreCase);
        }

        private static string SqlEscape(string? value)
        {
            if (value == null) return "''";
            return "'" + value.Replace("'", "''") + "'";
        }

        private static string SqlNullableEscape(string? value)
        {
            if (value == null) return "NULL";
            return "'" + value.Replace("'", "''") + "'";
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _connection?.Dispose();
            _connection = null;
            _isInitialized = false;
            _lock.Dispose();
            GC.SuppressFinalize(this);
        }

        /// <inheritdoc />
        public async ValueTask DisposeAsync()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_connection != null)
            {
                await _connection.DisposeAsync().ConfigureAwait(false);
                _connection = null;
            }

            _isInitialized = false;
            _lock.Dispose();
            GC.SuppressFinalize(this);
        }
    }
}

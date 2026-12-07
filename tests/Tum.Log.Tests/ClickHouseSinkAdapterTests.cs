// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class ClickHouseSinkAdapterTests
    {
        private class MockHttpMessageHandler : HttpMessageHandler
        {
            public HttpRequestMessage? LastRequest { get; private set; }
            public string? LastRequestBody { get; private set; }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                LastRequest = request;
                if (request.Content != null)
                {
                    LastRequestBody = await request.Content.ReadAsStringAsync(cancellationToken);
                }

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("OK")
                };
            }
        }

        [Fact]
        public void GetSchemaDefinitionSql_ReturnsValidMergeTreeDDL()
        {
            var options = new ClickHouseSinkOptions
            {
                Database = "siem_test_db",
                TableName = "siem_logs"
            };

            var adapter = new ClickHouseSinkAdapter(options);
            string ddl = adapter.GetSchemaDefinitionSql();

            Assert.Contains("CREATE TABLE IF NOT EXISTS siem_test_db.siem_logs", ddl);
            Assert.Contains("ENGINE = ReplacingMergeTree()", ddl);
            Assert.Contains("PARTITION BY toYYYYMMDD(timestamp)", ddl);
            Assert.Contains("ORDER BY (timestamp, log_id)", ddl);
            Assert.Contains("TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE", ddl);
            Assert.Contains("tamper_proof_hash FixedString(64)", ddl);
        }

        [Fact]
        public void GetSchemaDefinitionSql_ClampsRetentionBelow90DaysAndAllowsOptOut()
        {
            var clampedAdapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { RetentionDays = 30 });
            Assert.Contains("INTERVAL 90 DAY DELETE", clampedAdapter.GetSchemaDefinitionSql());

            var disabledAdapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { RetentionDays = 0 });
            Assert.DoesNotContain("TTL ", disabledAdapter.GetSchemaDefinitionSql());
        }

        [Fact]
        public void FormatJsonEachRowPayload_GeneratesNewlineDelimitedJson()
        {
            var entries = new List<TumLogEntry>
            {
                new TumLogEntry
                {
                    LogId = "test-log-1",
                    EventName = "AUTH.LOGIN",
                    Category = LogCategory.AuditTrail,
                    ClientIp = "192.168.1.100",
                    PayloadSanitized = "User login successful"
                },
                new TumLogEntry
                {
                    LogId = "test-log-2",
                    EventName = "DATA.EXPORT",
                    Category = LogCategory.PiiAccess,
                    ClientIp = "10.0.0.5",
                    PayloadSanitized = "Report exported"
                }
            };

            string payload = ClickHouseSinkAdapter.FormatJsonEachRowPayload(entries);
            string[] lines = payload.Trim().Split('\n');

            Assert.Equal(2, lines.Length);
            Assert.Contains("\"log_id\":\"test-log-1\"", lines[0]);
            Assert.Contains("\"event_name\":\"AUTH.LOGIN\"", lines[0]);
            Assert.Contains("\"defense_mode\":\"AuditOnly\"", lines[0]);
            Assert.Contains("\"log_id\":\"test-log-2\"", lines[1]);
            Assert.Contains("\"event_name\":\"DATA.EXPORT\"", lines[1]);
        }

        [Fact]
        public async Task InitializeAsync_FailsClosed_WhenHttpEndpointFails()
        {
            var failingHandler = new FailingHttpMessageHandler();
            var options = new ClickHouseSinkOptions
            {
                EndpointUri = "http://clickhouse.internal:8123",
                AutoCreateSchema = true,
                CustomHttpMessageHandler = failingHandler
            };

            var adapter = new ClickHouseSinkAdapter(options);
            await Assert.ThrowsAsync<HttpRequestException>(() => adapter.InitializeAsync());
        }

        private class FailingHttpMessageHandler : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError)
                {
                    Content = new StringContent("ClickHouse DDL failed")
                });
            }
        }

        [Fact]
        public async Task IngestBatchAsync_DispatchesJsonEachRowToClickHouseHttp()
        {
            var mockHandler = new MockHttpMessageHandler();
            var options = new ClickHouseSinkOptions
            {
                EndpointUri = "https://clickhouse.internal:8443",
                Database = "siem_vault",
                TableName = "security_events",
                Username = "siem_admin",
                Password = "SecretPassword123!",
                CustomHttpMessageHandler = mockHandler
            };

            var adapter = new ClickHouseSinkAdapter(options);

            var batch = new List<TumLogEntry>
            {
                new TumLogEntry
                {
                    LogId = "clickhouse-entry-1",
                    EventName = "FIREWALL.DROP",
                    Category = LogCategory.SecurityThreat,
                    ClientIp = "203.0.113.15"
                }
            };

            int written = await adapter.IngestBatchAsync(batch);

            Assert.Equal(1, written);
            Assert.NotNull(mockHandler.LastRequest);
            string unescapedQuery = Uri.UnescapeDataString(mockHandler.LastRequest!.RequestUri!.Query);
            Assert.Contains("INSERT INTO siem_vault.security_events FORMAT JSONEachRow", unescapedQuery);
            Assert.NotNull(mockHandler.LastRequestBody);
            Assert.Contains("clickhouse-entry-1", mockHandler.LastRequestBody);
            Assert.NotNull(mockHandler.LastRequest.Headers.Authorization);
            Assert.Equal("Basic", mockHandler.LastRequest.Headers.Authorization!.Scheme);
        }

        private class RecordingHttpMessageHandler : HttpMessageHandler
        {
            public List<string> Bodies { get; } = new();
            public Func<string, HttpResponseMessage>? Responder { get; set; }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                string body = request.Content != null
                    ? await request.Content.ReadAsStringAsync(cancellationToken)
                    : string.Empty;
                Bodies.Add(body);
                return Responder != null
                    ? Responder(body)
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("OK") };
            }
        }

        [Fact]
        public async Task IngestBatchAsync_SplitsBatchesSpanningMoreThan50Days_ToAvoidPartitionLimit()
        {
            var handler = new RecordingHttpMessageHandler();
            var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
            {
                EndpointUri = "https://clickhouse.internal:8443",
                CustomHttpMessageHandler = handler
            });

            var start = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var batch = new List<TumLogEntry>();
            for (int i = 0; i < 120; i++)
            {
                batch.Add(new TumLogEntry
                {
                    LogId = $"log-{i}",
                    TimestampUtc = start.AddDays(i),
                    EventName = "AUDIT.EVENT",
                    Category = LogCategory.AuditTrail,
                    ClientIp = "10.0.0.1"
                });
            }

            int written = await adapter.IngestBatchAsync(batch);

            Assert.Equal(120, written);
            Assert.Equal(3, handler.Bodies.Count);
        }

        [Fact]
        public async Task InitializeAsync_AppliesRemoveTtlWhenRetentionOptedOut_AndIgnoresMissingTtl()
        {
            var handler = new RecordingHttpMessageHandler
            {
                Responder = body => body.Contains("REMOVE TTL", StringComparison.Ordinal)
                    ? new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("Code: 36. DB::Exception: Table doesn't have any table TTL expression, cannot remove.") }
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("OK") }
            };

            var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
            {
                EndpointUri = "https://clickhouse.internal:8443",
                AutoCreateSchema = true,
                RetentionDays = 0,
                CustomHttpMessageHandler = handler
            });

            await adapter.InitializeAsync();

            Assert.Contains(handler.Bodies, b => b.Contains("REMOVE TTL", StringComparison.Ordinal));
        }
    }
}

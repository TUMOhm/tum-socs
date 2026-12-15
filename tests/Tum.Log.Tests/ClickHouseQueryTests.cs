// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class ClickHouseQueryTranslatorTests
    {
        [Theory]
        [InlineData("\"x' OR 1=1 --\"", "x' OR 1=1 --")]
        [InlineData("user:\"a\\b' OR '1'='1\"", "a\\b' OR '1'='1")]
        [InlineData("path:\"/x'); DROP TABLE logs; --\"", "/x'); DROP TABLE logs; --")]
        public void User_Input_Never_Appears_In_Sql_Text(string query, string hostile)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);

            Assert.DoesNotContain("OR 1=1", filter.Sql, StringComparison.Ordinal);
            Assert.DoesNotContain("DROP", filter.Sql, StringComparison.Ordinal);
            Assert.DoesNotContain("'1'='1", filter.Sql, StringComparison.Ordinal);
            Assert.Matches(@"\{q0:String\}", filter.Sql);
            Assert.Contains(filter.Parameters, p =>
                p.Value.Contains(hostile, StringComparison.OrdinalIgnoreCase) ||
                p.Value.Contains(hostile.Replace("\\", "\\\\"), StringComparison.OrdinalIgnoreCase));
        }

        [Theory]
        [InlineData("event:AUTH.*", "AUTH.%")]
        [InlineData("event:*LOGIN", "%LOGIN")]
        [InlineData("event:*LOG*", "%LOG%")]
        [InlineData("event:AUTH.LOGIN", "AUTH.LOGIN")]
        [InlineData("path:/api/100%_done*", "/api/100\\%\\_done%")]
        [InlineData("event:a*b", "a*b")]
        public void Wildcard_Fields_Map_To_Escaped_Like_Patterns(string query, string expectedPattern)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);

            var p = Assert.Single(filter.Parameters);
            Assert.Equal("String", p.Type);
            Assert.Equal(expectedPattern, p.Value);
            Assert.Contains("ilike(", filter.Sql);
        }

        [Fact]
        public void Non_Empty_Wildcard_Pattern_Never_Matches_An_Empty_Value()
        {
            // In memory, user:* skips logs without a user; '%' alone would match ''.
            Assert.Equal("ifNull(user_id, '') != ''",
                ClickHouseQueryTranslator.Translate("user:*").Sql);

            // user:"" still means "empty user", as in memory.
            Assert.Equal("ifNull(user_id, '') = {q0:String}", ClickHouseQueryTranslator.Translate("user:\"\"").Sql);
        }

        [Fact]
        public void Nullable_Columns_Are_Coalesced_Like_The_In_Memory_Engine()
        {
            Assert.Contains("ifNull(user_id, '')", ClickHouseQueryTranslator.Translate("user:alice").Sql);
            Assert.Contains("ifNull(request_path, '')", ClickHouseQueryTranslator.Translate("path:/x").Sql);
            Assert.Contains("ifNull(http_method, '')", ClickHouseQueryTranslator.Translate("method:POST").Sql);
        }

        [Fact]
        public void Status_Is_Bound_As_Int32_Null_Safe_And_Non_Numeric_Matches_Nothing()
        {
            var numeric = ClickHouseQueryTranslator.Translate("status:500");
            Assert.Equal("ifNull(status_code = {q0:Int32}, 0)", numeric.Sql);
            Assert.Equal("500", Assert.Single(numeric.Parameters).Value);

            // NOT keeps NULL rows out unless the comparison is coalesced to false.
            Assert.Equal("NOT (ifNull(status_code = {q0:Int32}, 0))", ClickHouseQueryTranslator.Translate("NOT status:500").Sql);

            var junk = ClickHouseQueryTranslator.Translate("status:abc");
            Assert.Equal("0", junk.Sql);
            Assert.Empty(junk.Parameters);
        }

        [Theory]
        [InlineData("payload:\u212Aey")]   // Kelvin sign: .NET lowers it to k, ClickHouse's lowerUTF8 keeps it
        [InlineData("\u212Aey")]
        public void A_Non_Ascii_Term_Also_Matches_The_Text_As_Typed(string query)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);
            Assert.Contains("ilike(payload_sanitized,", filter.Sql, StringComparison.Ordinal);
            Assert.Contains(filter.Parameters, p => p.Value == "%\u212Aey%");
            Assert.Contains("like(lowerUTF8(payload_sanitized),", filter.Sql, StringComparison.Ordinal);
        }

        [Fact]
        public void An_Ascii_Payload_Term_Keeps_Only_The_Indexed_Lowercase_Match()
        {
            var filter = ClickHouseQueryTranslator.Translate("payload:Key");
            Assert.DoesNotContain("ilike(payload_sanitized", filter.Sql, StringComparison.Ordinal);
            Assert.Equal("%key%", Assert.Single(filter.Parameters).Value);
        }

        [Fact]
        public void And_Binds_Tighter_Than_Or_And_Parentheses_Group()
        {
            var filter = ClickHouseQueryTranslator.Translate("category:AuditTrail OR category:SecurityThreat AND user:bob");
            Assert.Equal(
                "(ilike(category, {q0:String}) OR (ilike(category, {q1:String}) AND lowerUTF8(ifNull(user_id, '')) = {q2:String}))",
                filter.Sql);

            var grouped = ClickHouseQueryTranslator.Translate("(category:AuditTrail OR category:PiiAccess) AND NOT severity:Low");
            Assert.Equal(
                "((ilike(category, {q0:String}) OR ilike(category, {q1:String})) AND NOT (ilike(severity, {q2:String})))",
                grouped.Sql);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("*")]
        public void Empty_Or_Star_Matches_Everything(string? query)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);
            Assert.Equal("1", filter.Sql);
            Assert.Empty(filter.Parameters);
        }

        [Fact]
        public void Display_String_Escapes_Literals()
        {
            var filter = ClickHouseQueryTranslator.Translate("severity:\"o'brien\\x\"");
            Assert.Equal("ilike(severity, 'o\\'brien\\\\\\\\x')", filter.ToDisplayString());
        }

        [Theory]
        [InlineData("correlation:trace-123")]
        [InlineData("correlationid:trace-123")]
        [InlineData("correlation_id:trace-123")]
        public void CorrelationId_Maps_To_Exact_Bloom_Filter_Lookup(string query)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);
            Assert.Equal("correlation_id = {q0:String}", filter.Sql);
            var p = Assert.Single(filter.Parameters);
            Assert.Equal("trace-123", p.Value);
        }

        [Fact]
        public void ClientIp_And_UserId_Exact_Prefix_And_Cidr_Avoid_Ilike()
        {
            var ipExact = ClickHouseQueryTranslator.Translate("ip:2001:DB8::1");
            Assert.Equal("lowerUTF8(client_ip) = {q0:String}", ipExact.Sql);
            Assert.Equal("2001:db8::1", Assert.Single(ipExact.Parameters).Value);

            var ipPrefix = ClickHouseQueryTranslator.Translate("ip:192.168.1.*");
            Assert.Equal("(client_ip != '' AND like(lowerUTF8(client_ip), {q0:String}))", ipPrefix.Sql);
            Assert.Equal("192.168.1.%", Assert.Single(ipPrefix.Parameters).Value);

            var ipCidrV4 = ClickHouseQueryTranslator.Translate("ip:192.168.1.0/24");
            Assert.Equal("(isIPv4String(client_ip) AND isIPAddressInRange(client_ip, {q0:String}))", ipCidrV4.Sql);
            Assert.Equal("192.168.1.0/24", Assert.Single(ipCidrV4.Parameters).Value);

            var ipCidrV6 = ClickHouseQueryTranslator.Translate("ip:2001:db8::/32");
            Assert.Equal("(isIPv6String(client_ip) AND isIPAddressInRange(client_ip, {q0:String}))", ipCidrV6.Sql);

            var userExact = ClickHouseQueryTranslator.Translate("user:Alice");
            Assert.Equal("lowerUTF8(ifNull(user_id, '')) = {q0:String}", userExact.Sql);
            Assert.Equal("alice", Assert.Single(userExact.Parameters).Value);

            var userPrefix = ClickHouseQueryTranslator.Translate("user:svc_*");
            Assert.Equal("(ifNull(user_id, '') != '' AND like(lowerUTF8(ifNull(user_id, '')), {q0:String}))", userPrefix.Sql);
            Assert.Equal("svc\\_%", Assert.Single(userPrefix.Parameters).Value);
        }

        [Fact]
        public void FreeText_Uses_Indexed_LowerUtf8_And_Prunes_ClientIp_For_NonIp_Terms()
        {
            var nonIp = ClickHouseQueryTranslator.Translate("\"UNION SELECT\"");
            Assert.Equal(
                "(like(lowerUTF8(payload_sanitized), {q0:String}) OR like(lowerUTF8(event_name), {q0:String}) OR like(lowerUTF8(ifNull(request_path, '')), {q0:String}))",
                nonIp.Sql);
            Assert.DoesNotContain("client_ip", nonIp.Sql, StringComparison.Ordinal);
            Assert.DoesNotContain("ilike", nonIp.Sql, StringComparison.Ordinal);
            Assert.Equal("%union select%", Assert.Single(nonIp.Parameters).Value);

            var ipLike = ClickHouseQueryTranslator.Translate("192.168.1");
            Assert.Contains("OR like(lowerUTF8(client_ip), {q0:String})", ipLike.Sql, StringComparison.Ordinal);
            Assert.Equal("%192.168.1%", Assert.Single(ipLike.Parameters).Value);
        }
    }

    public class ClickHouseLogQueryStoreTests
    {
        private static readonly string[] ExpectedOrderedLogIds = ["a1", "a0"];
        private const string RowsBody =
            "{\"log_id\":\"a1\",\"timestamp\":\"2026-11-28 10:15:30.123\",\"event_name\":\"AUTH.FAIL\",\"category\":\"SecurityThreat\",\"severity\":\"Critical\",\"application_name\":\"sshd\",\"environment\":\"Production\",\"user_id\":\"root\",\"client_ip\":\"203.0.113.9\",\"request_path\":null,\"http_method\":null,\"status_code\":null,\"execution_duration_ms\":0,\"payload_sanitized\":\"Failed password for root\",\"pii_redacted_count\":0,\"tamper_proof_hash\":\"h1\",\"previous_entry_hash\":\"h0\",\"merkle_root\":\"m1\",\"correlation_id\":\"c1\",\"standard_action\":\"AUTH.FAIL\",\"defense_mode\":\"AuditOnly\",\"compliance_flags\":0}\n" +
            "{\"log_id\":\"a0\",\"timestamp\":\"2026-11-28 10:15:29.000\",\"event_name\":\"AUTH.FAIL\",\"category\":\"SecurityThreat\",\"severity\":\"Warning\",\"application_name\":\"nginx\",\"environment\":\"Production\",\"user_id\":null,\"client_ip\":\"198.51.100.4\",\"request_path\":\"/login\",\"http_method\":\"POST\",\"status_code\":401,\"execution_duration_ms\":1.5,\"payload_sanitized\":\"POST /login 401\",\"pii_redacted_count\":0,\"tamper_proof_hash\":\"h0\",\"previous_entry_hash\":\"g\",\"merkle_root\":\"m0\",\"correlation_id\":\"c0\",\"standard_action\":\"HTTP.REQUEST\",\"defense_mode\":\"AuditOnly\",\"compliance_flags\":0}\n";

        private static ClickHouseSinkAdapter CreateAdapter(HttpMessageHandler handler, bool enabled = true, ILogger<ClickHouseSinkAdapter>? logger = null, bool autoCreateSchema = false)
            => new(new ClickHouseSinkOptions
            {
                EndpointUri = "http://clickhouse:8123/",
                Database = "siem",
                TableName = "events",
                IsEnabled = enabled,
                AutoCreateSchema = autoCreateSchema,
                CustomHttpMessageHandler = handler
            }, logger: logger);

        [Fact]
        public async Task QueryAsync_Sends_Parameterized_Count_And_Page_Queries_With_Identical_Filters()
        {
            var handler = new ScriptedHandler(
                Respond("2\n", summary: "{\"read_rows\":\"1234\",\"read_bytes\":\"99\"}"),
                Respond(RowsBody));
            var adapter = CreateAdapter(handler);

            var result = await adapter.QueryAsync(new EventQueryRequest
            {
                Query = "event:AUTH.* OR status:401",
                FromUtc = new DateTimeOffset(2026, 11, 28, 17, 0, 0, TimeSpan.FromHours(7)),
                ToUtc = new DateTimeOffset(2026, 11, 28, 18, 0, 0, TimeSpan.FromHours(7)),
                Category = LogCategory.SecurityThreat,
                Limit = 2,
                Offset = 0
            });

            Assert.Equal(2, handler.Requests.Count);
            var (countUrl, countSql) = handler.Requests[0];
            var (rowsUrl, rowsSql) = handler.Requests[1];

            const string expectedWhere =
                "((event_name != '' AND ilike(event_name, {q0:String})) OR ifNull(status_code = {q1:Int32}, 0))" +
                " AND timestamp >= {r_from:DateTime64(3, 'UTC')}" +
                " AND timestamp <= {r_to:DateTime64(3, 'UTC')}" +
                " AND category = {r_category:String}";
            Assert.Equal($"SELECT count() FROM siem.events FINAL WHERE {expectedWhere} FORMAT TabSeparated", countSql);
            Assert.StartsWith("SELECT log_id, timestamp,", rowsSql);
            Assert.EndsWith($" FROM siem.events WHERE {expectedWhere} ORDER BY timestamp DESC, log_id DESC LIMIT 1 BY timestamp, log_id LIMIT 2 OFFSET 0 FORMAT JSONEachRow", rowsSql);

            string decoded = Uri.UnescapeDataString(rowsUrl);
            Assert.StartsWith("http://clickhouse:8123/?readonly=1&cancel_http_readonly_queries_on_client_close=1&", decoded);
            Assert.Contains("param_q0=AUTH.%", decoded);
            Assert.Contains("param_q1=401", decoded);
            Assert.Contains("param_r_from=2026-11-28 10:00:00.000", decoded);
            Assert.Contains("param_r_to=2026-11-28 11:00:00.000", decoded);
            Assert.Contains("param_r_category=SecurityThreat", decoded);
            Assert.Equal(countUrl, rowsUrl);

            Assert.Equal(LogQueryBackends.ClickHouse, result.Backend);
            Assert.Equal(2, result.TotalMatched);
            Assert.Equal(1234L, result.TotalScanned);
            Assert.Equal(ExpectedOrderedLogIds, result.Items.Select(i => i.LogId));

            var first = result.Items[0];
            Assert.Equal(new DateTimeOffset(2026, 11, 28, 10, 15, 30, 123, TimeSpan.Zero), first.TimestampUtc);
            Assert.Equal(LogCategory.SecurityThreat, first.Category);
            Assert.Null(first.StatusCode);
            Assert.Null(first.RequestPath);
            Assert.Equal(401, result.Items[1].StatusCode);
        }

        [Fact]
        public async Task Time_Bounds_Round_Inward_To_Stored_Millisecond_Precision()
        {
            var handler = new ScriptedHandler(Respond("0\n"), Respond(string.Empty));
            var from = new DateTimeOffset(2026, 11, 28, 10, 0, 0, 123, TimeSpan.Zero).AddTicks(5000); // .1235
            var to = new DateTimeOffset(2026, 11, 28, 11, 0, 0, 456, TimeSpan.Zero).AddTicks(9000);   // .4569

            await CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*", FromUtc = from, ToUtc = to });

            string decoded = Uri.UnescapeDataString(handler.Requests[0].Url);
            Assert.Contains("param_r_from=2026-11-28 10:00:00.124", decoded); // a row at .123 is excluded, as in memory
            Assert.Contains("param_r_to=2026-11-28 11:00:00.456", decoded);
        }

        [Theory]
        [InlineData("2026-11-28 10:15:30.123")]      // date_time_output_format=simple (default)
        [InlineData("2026-11-28T10:15:30.123Z")]     // iso
        [InlineData("1795860930.123")]               // unix_timestamp
        public void Stored_Timestamp_Parses_In_Every_ClickHouse_Output_Format(string wire)
            => Assert.Equal(new DateTimeOffset(2026, 11, 28, 10, 15, 30, 123, TimeSpan.Zero),
                ClickHouseSinkAdapter.ParseStoredTimestamp(wire));

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("28/11/2026 10:15")]
        [InlineData("not-a-time")]
        public void Unparseable_Timestamp_Is_A_Store_Error_Not_Year_0001(string? wire)
            => Assert.Throws<LogStoreUnavailableException>(() => ClickHouseSinkAdapter.ParseStoredTimestamp(wire));

        [Fact]
        public async Task Row_With_Unparseable_Timestamp_Fails_The_Query()
        {
            string badRow = RowsBody.Split('\n')[0].Replace("2026-11-28 10:15:30.123", "garbage", StringComparison.Ordinal);
            var handler = new ScriptedHandler(Respond("1\n"), Respond(badRow + "\n"));

            await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*" }));
        }

        [Theory]
        [InlineData("plain", "plain")]
        [InlineData("tab\there", "tab\\there")]
        [InlineData("back\\slash", "back\\\\slash")]
        [InlineData("line\nbreak\r", "line\\nbreak\\r")]
        public void Parameter_Values_Are_Encoded_For_ClickHouse_Escaped_Format(string raw, string wire)
            => Assert.Equal(wire, ClickHouseSinkAdapter.EscapeParameterValue(raw));

        [Fact]
        public async Task Quoted_Tab_And_Backslash_Survive_Transport()
        {
            var handler = new ScriptedHandler(Respond("0\n"), Respond(string.Empty));
            await CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "\"a\tb\\c\"" });

            // LIKE escaping first (\ -> \\), then Escaped-format encoding (each \ -> \\, tab -> \t).
            string decoded = Uri.UnescapeDataString(handler.Requests[0].Url);
            Assert.Contains("param_q0=%a\\tb\\\\\\\\c%", decoded);
        }

        [Fact]
        public async Task QueryAsync_Clamps_Limit_And_Offset()
        {
            var handler = new ScriptedHandler(Respond("0\n"), Respond(string.Empty));
            await CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*", Limit = 1_000_000, Offset = -5 });

            Assert.Contains("LIMIT 10000 OFFSET 0", handler.Requests[1].Sql);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("[]")]
        [InlineData("\"text\"")]
        [InlineData("{not json")]
        public async Task Missing_Or_Unusable_Summary_Reports_Scan_Count_As_Unknown(string? summary)
        {
            var handler = new ScriptedHandler(Respond("7\n", summary: summary), Respond(string.Empty));
            var result = await CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*" });

            Assert.Equal(7, result.TotalMatched);
            Assert.Null(result.TotalScanned);
        }

        [Fact]
        public async Task Error_Appended_To_A_200_Page_Is_A_Store_Error()
        {
            string firstRow = RowsBody.Split('\n')[0];
            var handler = new ScriptedHandler(
                Respond("1\n"),
                Respond(firstRow + "\nCode: 241. DB::Exception: Memory limit exceeded\n"));

            await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*" }));
        }

        [Fact]
        public async Task Server_Error_Body_Is_Neither_Leaked_Nor_Logged()
        {
            var logger = new CapturingLogger<ClickHouseSinkAdapter>();
            var handler = new ScriptedHandler(Respond("Code: 27. Cannot parse input: SECRET_SEARCH_TERM", HttpStatusCode.BadRequest));

            var ex = await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler, logger: logger).QueryAsync(new EventQueryRequest { Query = "*" }));

            Assert.DoesNotContain("SECRET_SEARCH_TERM", ex.Message);
            Assert.NotEmpty(logger.Messages);
            Assert.DoesNotContain(logger.Messages, m => m.Contains("SECRET_SEARCH_TERM"));
        }

        [Fact]
        public async Task QueryAsync_Throws_LogStoreUnavailable_When_Unreachable()
        {
            var handler = new ScriptedHandler(_ => throw new HttpRequestException("connection refused"));
            await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*" }));
        }

        // Query tests above cover the SQL only (autoCreateSchema: false); these two cover schema creation (TS-147).
        [Fact]
        public async Task First_Query_Creates_The_Schema_Before_Reading_And_Later_Queries_Do_Not()
        {
            // The hunt worker's first pass can run before the replicator has created the table.
            var ok = Respond(string.Empty);
            var handler = new ScriptedHandler(ok, ok, ok, ok, ok, ok, Respond("0\n"), Respond(string.Empty), Respond("0\n"), Respond(string.Empty));
            var adapter = CreateAdapter(handler, autoCreateSchema: true);

            await adapter.QueryAsync(new EventQueryRequest { Query = "method:POST" });
            await adapter.QueryAsync(new EventQueryRequest { Query = "user:alice" });

            Assert.Equal(10, handler.Requests.Count);
            Assert.StartsWith("CREATE DATABASE IF NOT EXISTS siem", handler.Requests[0].Sql);
            Assert.Contains("CREATE TABLE IF NOT EXISTS siem.events", handler.Requests[1].Sql);
            Assert.All(handler.Requests.Skip(6), r => Assert.StartsWith("SELECT ", r.Sql));
        }

        [Fact]
        public async Task A_Schema_That_Cannot_Be_Created_Is_A_Store_Error_And_Nothing_Is_Read()
        {
            var handler = new ScriptedHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("boom") });

            await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler, autoCreateSchema: true).QueryAsync(new EventQueryRequest { Query = "*" }));
            Assert.DoesNotContain(handler.Requests, r => r.Sql.StartsWith("SELECT ", StringComparison.Ordinal));
        }

        [Fact]
        public async Task A_Schema_Request_That_Times_Out_Is_A_Store_Error_Not_A_Cancellation()
        {
            // HttpClient reports its own timeout as TaskCanceledException; the hunt worker stops on a bare cancellation.
            var handler = new ScriptedHandler(_ => throw new TaskCanceledException("HttpClient.Timeout elapsed"));

            await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler, autoCreateSchema: true).QueryAsync(new EventQueryRequest { Query = "*" }));
        }

        [Fact]
        public async Task Caller_Cancellation_During_Schema_Creation_Stays_A_Cancellation()
        {
            var handler = new HangingHandler();
            using var cts = new CancellationTokenSource();
            var query = CreateAdapter(handler, autoCreateSchema: true).QueryAsync(new EventQueryRequest { Query = "*" }, cts.Token);
            await handler.Started.Task;
            cts.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => query);
        }

        [Fact]
        public async Task QueryAsync_Throws_LogStoreUnavailable_When_Disabled()
        {
            var handler = new ScriptedHandler();
            await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler, enabled: false).QueryAsync(new EventQueryRequest { Query = "*" }));
            Assert.Empty(handler.Requests);
        }

        [Fact]
        public async Task Identical_Concurrent_Queries_Share_One_ClickHouse_Round_Trip()
        {
            var handler = new GatedHandler(RowsBody);
            var adapter = CreateAdapter(handler);
            var request = new EventQueryRequest { Query = "event:AUTH.*", FromUtc = DateTimeOffset.UnixEpoch, ToUtc = DateTimeOffset.UnixEpoch.AddDays(1), Limit = 2 };

            var queries = Enumerable.Range(0, 20).Select(_ => adapter.QueryAsync(request)).ToList();
            handler.Release.SetResult();
            var results = await Task.WhenAll(queries);

            Assert.Equal(2, handler.Requests);   // one count + one page, not 20 of each
            Assert.All(results, r => Assert.Equal(ExpectedOrderedLogIds, r.Items.Select(i => i.LogId)));

            // Each caller gets its own copy: changing one (as the replication-tail merge does) leaves the others alone.
            results[0].Items.Clear();
            results[0].TotalMatched = 99;
            Assert.Equal(2, results[1].Items.Count);
            Assert.Equal(2, results[1].TotalMatched);

            await adapter.QueryAsync(new EventQueryRequest { Query = "event:OTHER", FromUtc = request.FromUtc, ToUtc = request.ToUtc, Limit = 2 });
            Assert.Equal(4, handler.Requests);   // a different query is not shared
        }

        [Fact]
        public async Task A_Failed_Query_Is_Not_Reused()
        {
            var handler = new ScriptedHandler(
                Respond("boom", HttpStatusCode.InternalServerError),
                Respond("2\n"),
                Respond(RowsBody));
            var adapter = CreateAdapter(handler);
            var request = new EventQueryRequest { Query = "*", FromUtc = DateTimeOffset.UnixEpoch, ToUtc = DateTimeOffset.UnixEpoch.AddDays(1), Limit = 2 };

            await Assert.ThrowsAsync<LogStoreUnavailableException>(() => adapter.QueryAsync(request));
            var result = await adapter.QueryAsync(request);

            Assert.Equal(2, result.TotalMatched);
            Assert.Equal(3, handler.Requests.Count);
        }

        [Fact]
        public async Task Caller_Cancellation_Aborts_A_Pending_Request()
        {
            var handler = new HangingHandler();
            using var cts = new CancellationTokenSource();
            var query = CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*" }, cts.Token);

            await handler.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            cts.Cancel();

            var ex = await Record.ExceptionAsync(() => query.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.IsAssignableFrom<OperationCanceledException>(ex);
            Assert.IsNotType<LogStoreUnavailableException>(ex);
        }

        [Theory]
        [InlineData("http://clickhouse.internal:8123", false)]
        [InlineData("http://logs.example.com:8123", false)]
        [InlineData("http://logs.example.com:8123", true)]
        public void Adapter_Rejects_Cleartext_Credentials_Without_Private_OptIn(string endpoint, bool allowInsecure)
        {
            Assert.Throws<InvalidOperationException>(() => new ClickHouseSinkAdapter(new ClickHouseSinkOptions
            {
                EndpointUri = endpoint,
                Username = "siem_reader",
                Password = "secret",
                AllowInsecureTransport = allowInsecure,
                CustomHttpMessageHandler = new ScriptedHandler()
            }));
        }

        [Fact]
        public async Task Adapter_Allows_Credentials_Over_Https_For_Queries_And_Ingest()
        {
            var handler = new ScriptedHandler(
                Respond("1\n"),
                Respond(RowsBody.Split('\n')[0] + "\n"),
                Respond("OK"));
            var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
            {
                EndpointUri = "https://logs.example.com:8443",
                Database = "siem",
                TableName = "events",
                Username = "siem_reader",
                Password = "secret",
                AutoCreateSchema = false,   // transport only; schema creation has its own tests
                CustomHttpMessageHandler = handler
            });

            var result = await adapter.QueryAsync(new EventQueryRequest { Query = "*" });
            Assert.Single(result.Items);

            int written = await adapter.IngestBatchAsync(new[] { new TumLogEntry { LogId = "x1", EventName = "TEST" } });
            Assert.Equal(1, written);
            Assert.Equal(3, handler.Requests.Count);
        }

        private static Func<HttpRequestMessage, HttpResponseMessage> Respond(
            string body, HttpStatusCode status = HttpStatusCode.OK, string? summary = null) => _ =>
        {
            var response = new HttpResponseMessage(status) { Content = new StringContent(body) };
            if (summary != null)
            {
                response.Headers.TryAddWithoutValidation("X-ClickHouse-Summary", summary);
            }

            return response;
        };

        private sealed class ScriptedHandler : HttpMessageHandler
        {
            private readonly Queue<Func<HttpRequestMessage, HttpResponseMessage>> _responses;

            public ScriptedHandler(params Func<HttpRequestMessage, HttpResponseMessage>[] responses)
                => _responses = new Queue<Func<HttpRequestMessage, HttpResponseMessage>>(responses);

            public List<(string Url, string Sql)> Requests { get; } = new();

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string sql = request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
                Requests.Add((request.RequestUri!.AbsoluteUri, sql));
                return _responses.Dequeue()(request);
            }
        }

        /// <summary>Holds every request until <see cref="Release"/>, then answers a count of 2 or <c>rows</c>.</summary>
        private sealed class GatedHandler(string rows) : HttpMessageHandler
        {
            private int _requests;

            public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

            public int Requests => Volatile.Read(ref _requests);

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Interlocked.Increment(ref _requests);
                await Release.Task.WaitAsync(cancellationToken);
                string sql = await request.Content!.ReadAsStringAsync(cancellationToken);
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(sql.StartsWith("SELECT count()", StringComparison.Ordinal) ? "2\n" : rows) };
            }
        }

        /// <summary>Never answers; completes only when the request's own token is cancelled.</summary>
        private sealed class HangingHandler : HttpMessageHandler
        {
            public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Started.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken);
                throw new InvalidOperationException("unreachable");
            }
        }

        private sealed class CapturingLogger<T> : ILogger<T>
        {
            public List<string> Messages { get; } = new();

            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => Messages.Add(formatter(state, exception) + (exception?.ToString() ?? string.Empty));
        }
    }
}

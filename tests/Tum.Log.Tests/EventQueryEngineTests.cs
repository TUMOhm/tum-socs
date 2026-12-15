// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class EventQueryEngineTests
    {
        private static readonly string[] ExpectedMatchedLogIds = ["evt-1"];
        private readonly EventQueryEngine _engine = new();

        private readonly List<TumLogEntry> _sampleEntries = new()
        {
            new TumLogEntry
            {
                LogId = "log-001",
                EventName = "AUTH.LOGIN",
                Category = LogCategory.AuditTrail,
                Severity = "Information",
                ClientIp = "192.168.1.50",
                UserId = "alice",
                CorrelationId = "corr-001",
                PayloadSanitized = "User alice logged in successfully from desktop"
            },
            new TumLogEntry
            {
                LogId = "log-002",
                EventName = "HTTP.REQUEST",
                Category = LogCategory.SecurityThreat,
                Severity = "Critical",
                ClientIp = "203.0.113.195",
                RequestPath = "/api/v1/users",
                HttpMethod = "POST",
                StatusCode = 500,
                PayloadSanitized = "POST /api/v1/users id=1 UNION SELECT password FROM users--"
            },
            new TumLogEntry
            {
                LogId = "log-003",
                EventName = "FILE.ACCESS",
                Category = LogCategory.PiiAccess,
                Severity = "Warning",
                ClientIp = "10.0.0.12",
                UserId = "bob",
                RequestPath = "/export/customer_records.csv",
                PayloadSanitized = "Exported 500 Thai Citizen KYC records"
            }
        };

        [Fact]
        public void ExecuteQuery_MatchesFieldExact_AndTranslatesToSql()
        {
            var req = new EventQueryRequest
            {
                Query = "category:SecurityThreat AND severity:Critical"
            };

            var res = _engine.ExecuteQuery(_sampleEntries, req);

            Assert.Equal(1, res.TotalMatched);
            Assert.Single(res.Items);
            Assert.Equal("log-002", res.Items[0].LogId);
            Assert.Contains("ilike(category, 'SecurityThreat')", res.TranslatedSqlWhere);
            Assert.Contains("ilike(severity, 'Critical')", res.TranslatedSqlWhere);
        }

        [Fact]
        public void ExecuteQuery_Finds_One_Event_By_LogId()
        {
            var res = _engine.ExecuteQuery(_sampleEntries, new EventQueryRequest { Query = "logid:log-003" });

            Assert.Equal("log-003", Assert.Single(res.Items).LogId);
            Assert.Contains("log_id = 'log-003'", res.TranslatedSqlWhere);
            Assert.Empty(_engine.ExecuteQuery(_sampleEntries, new EventQueryRequest { Query = "logid:LOG-003" }).Items);   // ids are exact
        }

        [Fact]
        public void ExecuteQuery_SupportsWildcardAndFreeTextSearch()
        {
            var req = new EventQueryRequest
            {
                Query = "\"UNION SELECT\""
            };

            var res = _engine.ExecuteQuery(_sampleEntries, req);

            Assert.Equal(1, res.TotalMatched);
            Assert.Equal("log-002", res.Items[0].LogId);
            // Lower-cased like() over lowerUTF8(): the form the payload n-gram skip index can serve.
            Assert.Contains("like(lowerUTF8(payload_sanitized), '%union select%')", res.TranslatedSqlWhere);
        }

        [Fact]
        public void ExecuteQuery_SupportsWildcardOnFieldNames()
        {
            var req = new EventQueryRequest
            {
                Query = "event:AUTH.*"
            };

            var res = _engine.ExecuteQuery(_sampleEntries, req);

            Assert.Equal(1, res.TotalMatched);
            Assert.Equal("log-001", res.Items[0].LogId);
        }

        [Fact]
        public void ExecuteQuery_SupportsNotOperator()
        {
            var req = new EventQueryRequest
            {
                Query = "category:SecurityThreat NOT user:bob"
            };

            var res = _engine.ExecuteQuery(_sampleEntries, req);

            Assert.Equal(1, res.TotalMatched);
            Assert.Equal("log-002", res.Items[0].LogId);
        }

        [Fact]
        public void ExecuteQuery_SupportsStatusCodeNumericFilter()
        {
            var req = new EventQueryRequest
            {
                Query = "status:500"
            };

            var res = _engine.ExecuteQuery(_sampleEntries, req);

            Assert.Equal(1, res.TotalMatched);
            Assert.Equal(500, res.Items[0].StatusCode);
            Assert.Contains("status_code = 500", res.TranslatedSqlWhere);
        }

        [Fact]
        public void ExecuteQuery_RespectsAndOverOrPrecedenceAndParentheses()
        {
            // log-001: AuditTrail, Information, alice
            // log-002: SecurityThreat, Critical, status=500
            // log-003: PiiAccess, Warning, bob
            // Query: category:AuditTrail OR category:SecurityThreat AND user:bob
            // With AND > OR: AuditTrail OR (SecurityThreat AND bob) => matches log-001 ONLY.
            // Without precedence (left-to-right): (AuditTrail OR SecurityThreat) AND bob => would match NOTHING.
            var res = _engine.ExecuteQuery(_sampleEntries, new EventQueryRequest
            {
                Query = "category:AuditTrail OR category:SecurityThreat AND user:bob"
            });

            Assert.Equal(1, res.TotalMatched);
            Assert.Equal("log-001", res.Items[0].LogId);

            // With explicit parentheses: (category:AuditTrail OR category:PiiAccess) AND user:bob => log-003 ONLY.
            var parenRes = _engine.ExecuteQuery(_sampleEntries, new EventQueryRequest
            {
                Query = "(category:AuditTrail OR category:PiiAccess) AND user:bob"
            });

            Assert.Equal(1, parenRes.TotalMatched);
            Assert.Equal("log-003", parenRes.Items[0].LogId);
        }

        [Fact]
        public void LogId_Field_Matches_Exactly_One_Event_In_Memory_And_Translates_To_The_Column()
        {
            var engine = new Tum.Trust.Security.Infrastructure.Query.EventQueryEngine();
            var entries = new[]
            {
                new Tum.Trust.Security.Core.Models.Logging.TumLogEntry { LogId = "evt-1", EventName = "AUTH.FAILED" },
                new Tum.Trust.Security.Core.Models.Logging.TumLogEntry { LogId = "evt-2", EventName = "AUTH.FAILED", PayloadSanitized = "mentions evt-1" },
            };

            var predicate = engine.CompilePredicate("logid:evt-1");
            Assert.Equal(ExpectedMatchedLogIds, entries.Where(predicate).Select(e => e.LogId));
            Assert.Contains("log_id", engine.TranslateToSqlWhere("logid:evt-1"), StringComparison.Ordinal);
        }

        [Fact]
        public void CorrelationId_And_ClientIp_Cidr_Match_Consistently_In_Memory_And_Sql()
        {
            var corrRes = _engine.ExecuteQuery(_sampleEntries, new EventQueryRequest { Query = "correlation_id:corr-001" });
            Assert.Equal("log-001", Assert.Single(corrRes.Items).LogId);
            Assert.Equal("correlation_id = 'corr-001'", corrRes.TranslatedSqlWhere);

            // Case-exact identifier semantics, matching log_id.
            Assert.Empty(_engine.ExecuteQuery(_sampleEntries, new EventQueryRequest { Query = "correlation_id:CORR-001" }).Items);

            var cidrRes = _engine.ExecuteQuery(_sampleEntries, new EventQueryRequest { Query = "ip:192.168.1.0/24" });
            Assert.Equal("log-001", Assert.Single(cidrRes.Items).LogId);
            Assert.Equal("(isIPv4String(client_ip) AND isIPAddressInRange(client_ip, '192.168.1.0/24'))", cidrRes.TranslatedSqlWhere);
        }
    }
}

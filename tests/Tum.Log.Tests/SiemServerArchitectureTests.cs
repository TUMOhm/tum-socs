// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Interfaces;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Alerts;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Query;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Server.Middleware;
using Tum.Siem.Server.DTOs.Requests;
using Tum.Siem.Server.DTOs.Responses;

namespace Tum.Trust.Security.Tests
{
    public class SiemServerArchitectureTests
    {
        private sealed class FakeTimeProvider : TimeProvider
        {
            private DateTimeOffset _utcNow;

            public FakeTimeProvider(DateTimeOffset initialUtc)
            {
                _utcNow = initialUtc;
            }

            public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

            public override DateTimeOffset GetUtcNow() => _utcNow;
        }

        private sealed class StaticOptionsMonitor<T> : IOptionsMonitor<T> where T : class, new()
        {
            public StaticOptionsMonitor(T value) => CurrentValue = value;
            public T CurrentValue { get; }
            public T Get(string? name) => CurrentValue;
            public IDisposable? OnChange(Action<T, string?> listener) => null;
        }

        [Fact]
        public void SigmaRuleLoaderService_Should_Load_And_Register_Rules()
        {
            var sigmaEngine = new SigmaRuleEngine();
            var options = Options.Create(new SiemServerOptions { RulesDirectory = "rules" });
            var loader = new SigmaRuleLoaderService(sigmaEngine, options, NullLogger<SigmaRuleLoaderService>.Instance);

            int loaded = loader.LoadAllRules();
            Assert.True(loaded >= 0);

            string customRuleYaml = @"
title: Dynamic Detection Test
id: 11112222-3333-4444-5555-666677778888
status: stable
level: critical
tags:
    - attack.execution
detection:
    selection:
        payloadSanitized|contains: 'DUMP_MEMORY'
    condition: selection
";
            var rule = loader.RegisterFromYaml(customRuleYaml);
            Assert.NotNull(rule);
            Assert.Equal("Dynamic Detection Test", rule.Title);
            Assert.Equal("11112222-3333-4444-5555-666677778888", rule.Id);
        }

        [Fact]
        public async Task EventIngestionPipeline_Should_Process_Log_And_Return_Response()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "pipeline_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            try
            {
                var tumOptions = new TumLogOptions { StorageDirectory = testDir };
                var storage = new TamperProofLogChain(tumOptions);
                var piiSanitizer = new TumPiiSanitizer();
                var threatDetector = new TumThreatDetector();
                var leakDetector = new OutboundLeakDetector(piiSanitizer, tumOptions);
                var endpointRegistry = new EndpointRegistry();
                var dispatcher = new LogSinkDispatcher(tumOptions, storage);
                var engine = new TumLogEngine(piiSanitizer, threatDetector, leakDetector, storage, dispatcher, endpointRegistry, tumOptions);

                var sigmaEngine = new SigmaRuleEngine();
                var riskEngine = new DynamicRiskEngine();
                var analytics = new ThreatAnalyticsEngine(storage, sigmaEngine, null, tumOptions);
                var alertDispatcher = new AlertDispatcher(Array.Empty<AlertChannelConfig>());
                var siemOptions = Options.Create(new SiemServerOptions { AlertRiskThreshold = 70.0 });

                var pipeline = new EventIngestionPipeline(
                    engine,
                    sigmaEngine,
                    riskEngine,
                    analytics,
                    alertDispatcher,
                    siemOptions,
                    NullLogger<EventIngestionPipeline>.Instance);

                var entry = new TumLogEntry
                {
                    EventName = "HTTP.REQUEST",
                    Category = LogCategory.SecurityThreat,
                    Severity = "Critical",
                    ClientIp = "185.220.101.5",
                    RequestPath = "/login",
                    PayloadSanitized = "user=admin' UNION SELECT password FROM users--"
                };

                var response = await pipeline.IngestAsync(entry);

                Assert.NotNull(response);
                Assert.False(string.IsNullOrEmpty(response.LogId));
                Assert.False(string.IsNullOrEmpty(response.TamperProofHash));
                Assert.True(response.RiskScore >= 0);
            }
            finally
            {
                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task StatusController_Should_Return_Degraded_When_Chain_Broken_And_Null_Ntp()
        {
            var brokenStorage = new BrokenChainStubStorage();
            var tumOptions = new TumLogOptions();
            var sigmaEngine = new SigmaRuleEngine();
            var siemOptions = Options.Create(new SiemServerOptions());

            var controller = new StatusController(brokenStorage, sigmaEngine, tumOptions, siemOptions);
            var actionResult = await controller.GetStatus(CancellationToken.None);

            var okResult = Assert.IsType<OkObjectResult>(actionResult);
            var status = Assert.IsType<SystemStatusResponse>(okResult.Value);

            Assert.Equal("Degraded", status.Status);
            Assert.False(status.ChainIntact);
            Assert.Null(status.NtpSynchronizedWith);
        }

        private sealed class BrokenChainStubStorage : Tum.Trust.Security.Core.Interfaces.Logging.ITamperProofLogStorage
        {
            public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
                => throw new NotImplementedException();
            public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
                => Task.FromResult(false);
            public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
                => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());
            public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
                => Task.FromResult(string.Empty);
        }

        [Fact]
        public async Task StatusController_Should_Fail_Closed_Without_Blocking_When_ColdStart_Verify_Exceeds_Grace_Window()
        {
            var verifyTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var slowStorage = new ControllableVerifyStubStorage(() => verifyTcs.Task);
            var controller = new StatusController(slowStorage, new SigmaRuleEngine(), new TumLogOptions(), Options.Create(new SiemServerOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            var firstResult = Assert.IsType<OkObjectResult>(await controller.GetStatus(CancellationToken.None));
            sw.Stop();
            var firstStatus = Assert.IsType<SystemStatusResponse>(firstResult.Value);

            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"Expected bounded return, took {sw.Elapsed}");
            Assert.Equal("Degraded", firstStatus.Status);
            Assert.False(firstStatus.ChainIntact);

            verifyTcs.SetResult(true);
            await Task.Delay(100);

            var secondResult = Assert.IsType<OkObjectResult>(await controller.GetStatus(CancellationToken.None));
            var secondStatus = Assert.IsType<SystemStatusResponse>(secondResult.Value);
            Assert.Equal("Operational", secondStatus.Status);
            Assert.True(secondStatus.ChainIntact);
        }

        [Fact]
        public async Task StatusController_Should_Fail_Closed_When_Verify_Throws()
        {
            var throwingStorage = new ControllableVerifyStubStorage(() => Task.FromException<bool>(new IOException("disk read error")));
            var controller = new StatusController(throwingStorage, new SigmaRuleEngine(), new TumLogOptions(), Options.Create(new SiemServerOptions()));

            var okResult = Assert.IsType<OkObjectResult>(await controller.GetStatus(CancellationToken.None));
            var status = Assert.IsType<SystemStatusResponse>(okResult.Value);

            Assert.Equal("Degraded", status.Status);
            Assert.False(status.ChainIntact);
        }

        private sealed class ControllableVerifyStubStorage(Func<Task<bool>> verifyFunc)
            : Tum.Trust.Security.Core.Interfaces.Logging.ITamperProofLogStorage
        {
            public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
                => throw new NotImplementedException();
            public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
                => verifyFunc();
            public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
                => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());
            public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
                => Task.FromResult(string.Empty);
        }

        [Fact]
        public async Task GlobalExceptionMiddleware_Should_Not_Leak_Raw_Exception_Message_In_Production()
        {
            var env = new TestHostEnvironment { EnvironmentName = "Production" };
            var middleware = new Tum.Siem.Server.Middleware.GlobalExceptionMiddleware(
                _ => throw new InvalidOperationException("SENSITIVE_DB_CONNECTION_STRING_LEAK"),
                NullLogger<Tum.Siem.Server.Middleware.GlobalExceptionMiddleware>.Instance,
                env);

            var context = new DefaultHttpContext();
            await using var bodyStream = new MemoryStream();
            context.Response.Body = bodyStream;

            await middleware.InvokeAsync(context);

            Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
            bodyStream.Position = 0;
            string body = await new StreamReader(bodyStream).ReadToEndAsync();
            Assert.DoesNotContain("SENSITIVE_DB_CONNECTION_STRING_LEAK", body, StringComparison.Ordinal);
            Assert.DoesNotContain("InvalidOperationException", body, StringComparison.Ordinal);
        }

        [Fact]
        public async Task GlobalExceptionMiddleware_Should_Map_LogStoreUnavailable_To_503_Without_Leaking_Details()
        {
            var env = new TestHostEnvironment { EnvironmentName = "Production" };
            var middleware = new Tum.Siem.Server.Middleware.GlobalExceptionMiddleware(
                _ => throw new LogStoreUnavailableException("ClickHouse query failed (500) at 10.0.0.5"),
                NullLogger<Tum.Siem.Server.Middleware.GlobalExceptionMiddleware>.Instance,
                env);

            var context = new DefaultHttpContext();
            await using var bodyStream = new MemoryStream();
            context.Response.Body = bodyStream;

            await middleware.InvokeAsync(context);

            Assert.Equal(StatusCodes.Status503ServiceUnavailable, context.Response.StatusCode);
            bodyStream.Position = 0;
            string body = await new StreamReader(bodyStream).ReadToEndAsync();
            Assert.DoesNotContain("10.0.0.5", body, StringComparison.Ordinal);
        }

        private sealed class TestHostEnvironment : Microsoft.Extensions.Hosting.IHostEnvironment
        {
            public string EnvironmentName { get; set; } = "Production";
            public string ApplicationName { get; set; } = "Tum.Siem.Server";
            public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
            public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; }
                = new Microsoft.Extensions.FileProviders.NullFileProvider();
        }

        [Fact]
        public async Task StatusController_Should_Return_Honest_Status_And_Null_Ntp_When_Unsynced()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "status_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            try
            {
                var tumOptions = new TumLogOptions { StorageDirectory = testDir };
                var storage = new TamperProofLogChain(tumOptions);
                var sigmaEngine = new SigmaRuleEngine();
                var siemOptions = Options.Create(new SiemServerOptions());

                var controller = new StatusController(storage, sigmaEngine, tumOptions, siemOptions);
                var actionResult = await controller.GetStatus(CancellationToken.None);

                var okResult = Assert.IsType<OkObjectResult>(actionResult);
                var status = Assert.IsType<SystemStatusResponse>(okResult.Value);

                Assert.Equal("Operational", status.Status);
                Assert.Equal("TUM-OpenSIEM Sovereign Edition", status.Engine);
                Assert.True(status.ChainIntact);
                Assert.Null(status.NtpSynchronizedWith);
            }
            finally
            {
                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task DashboardController_Should_Return_Summary_Graph_And_Compliance()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "dash_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            try
            {
                var tumOptions = new TumLogOptions { StorageDirectory = testDir };
                var storage = new TamperProofLogChain(tumOptions);
                var sigmaEngine = new SigmaRuleEngine();
                var analytics = new ThreatAnalyticsEngine(storage, sigmaEngine, null, tumOptions);

                var controller = new DashboardController(analytics);

                var summaryResult = Assert.IsType<OkObjectResult>(controller.GetSummary());
                Assert.NotNull(summaryResult.Value);

                var graphResult = Assert.IsType<OkObjectResult>(controller.GetAttackGraph(25));
                Assert.NotNull(graphResult.Value);

                var complianceResult = Assert.IsType<OkObjectResult>(await controller.GetComplianceReport());
                Assert.NotNull(complianceResult.Value);
            }
            finally
            {
                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task LogsController_Should_Ingest_And_Query_Logs()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "logs_ctrl_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            try
            {
                var tumOptions = new TumLogOptions { StorageDirectory = testDir };
                var storage = new TamperProofLogChain(tumOptions);
                var piiSanitizer = new TumPiiSanitizer();
                var threatDetector = new TumThreatDetector();
                var leakDetector = new OutboundLeakDetector(piiSanitizer, tumOptions);
                var endpointRegistry = new EndpointRegistry();
                var dispatcher = new LogSinkDispatcher(tumOptions, storage);
                var engine = new TumLogEngine(piiSanitizer, threatDetector, leakDetector, storage, dispatcher, endpointRegistry, tumOptions);

                var sigmaEngine = new SigmaRuleEngine();
                var riskEngine = new DynamicRiskEngine();
                var analytics = new ThreatAnalyticsEngine(storage, sigmaEngine, null, tumOptions);
                var queryEngine = new EventQueryEngine();
                var alertDispatcher = new AlertDispatcher(Array.Empty<AlertChannelConfig>());
                var siemOptions = Options.Create(new SiemServerOptions());

                var pipeline = new EventIngestionPipeline(engine, sigmaEngine, riskEngine, analytics, alertDispatcher, siemOptions, NullLogger<EventIngestionPipeline>.Instance);
                var controller = new LogsController(pipeline, storage, new InMemoryRecentLogQueryStore(storage, queryEngine));

                var entry = new TumLogEntry
                {
                    EventName = "TEST.EVENT",
                    Category = LogCategory.AuditTrail,
                    ClientIp = "10.0.0.99",
                    PayloadSanitized = "Test Payload"
                };

                var ingestResult = Assert.IsType<OkObjectResult>(await controller.Ingest(entry, CancellationToken.None));
                Assert.NotNull(ingestResult.Value);

                var queryResult = Assert.IsType<OkObjectResult>(await controller.Query(new QueryLogsRequest { Query = "*" }));
                var queryPayload = Assert.IsType<EventQueryResult>(queryResult.Value);
                Assert.Equal(LogQueryBackends.InMemoryRecent, queryPayload.Backend);
                Assert.Contains(queryPayload.Items, e => e.EventName == "TEST.EVENT");

                var liveResult = Assert.IsType<OkObjectResult>(await controller.GetLiveFeed(10));
                Assert.NotNull(liveResult.Value);
            }
            finally
            {
                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }

        [Fact]
        public void AuthService_Should_Authenticate_And_Validate_Configured_Users()
        {
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    // Own directory: seeded accounts are persisted, so a shared default would leak between tests.
                    ["Siem:StorageDirectory"] = Path.Combine(Path.GetTempPath(), "auth_cfg_" + Guid.NewGuid().ToString("N")),
                    ["Auth:SigningKey"] = "unit-test-signing-key-at-least-32-bytes-long!!",
                    ["Auth:AdminPassword"] = "StrongTestAdmin#2026!",
                    ["Auth:AnalystPassword"] = "StrongTestAnalyst#2026!"
                })
                .Build();

            var auth = new AuthService(NullLogger<AuthService>.Instance, config);

            var res = auth.Authenticate(new LoginRequest { Username = "admin", Password = "StrongTestAdmin#2026!" });
            Assert.NotNull(res);
            Assert.False(string.IsNullOrEmpty(res.Token));
            Assert.Equal("Administrator", res.User.Role);

            var profile = auth.ValidateToken(res.Token);
            Assert.NotNull(profile);
            Assert.Equal("admin", profile.Username);

            var invalid = auth.Authenticate(new LoginRequest { Username = "admin", Password = "WrongPassword" });
            Assert.Null(invalid);
        }

        private static IConfiguration ReplicaConfig(string dir) => new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Auth:SigningKey"] = "unit-test-signing-key-at-least-32-bytes-long!!",
                ["Auth:AdminPassword"] = "StrongTestAdmin#2026!"
            })
            .Build();

        [Fact]
        public async Task Replicas_Seeding_A_Shared_Registry_Concurrently_Agree_On_Account_Identity()
        {
            string dir = Path.Combine(Path.GetTempPath(), "auth_replicas_" + Guid.NewGuid().ToString("N"));
            try
            {
                var replicas = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => new AuthService(NullLogger<AuthService>.Instance, ReplicaConfig(dir)))));

                Assert.Single(replicas.Select(r => r.GetUsers().Single(u => u.Username == "admin").AccountId).Distinct());
                string token = replicas[0].Authenticate(new LoginRequest { Username = "admin", Password = "StrongTestAdmin#2026!" })!.Token;
                Assert.All(replicas, r => Assert.NotNull(r.ValidateToken(token)));
            }
            finally
            {
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        [Fact]
        public void A_Registry_That_Fails_To_Load_Is_Not_Overwritten_By_Seeding()
        {
            string dir = Path.Combine(Path.GetTempPath(), "auth_badreg_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                string registry = Path.Combine(dir, "users_registry.json");
                File.WriteAllText(registry, "[{ not json");

                var auth = new AuthService(NullLogger<AuthService>.Instance, ReplicaConfig(dir));
                Assert.Equal("[{ not json", File.ReadAllText(registry));

                // Later writes are refused too: they would replace accounts this process never loaded.
                var ex = Record.Exception(() => auth.CreateUser(new Tum.Siem.Domain.Entities.Identity.CreateUserRequest { Username = "newbie", Password = "NewbiePassword!2026", Role = "SOCAnalyst" }, "admin"));
                Assert.IsType<InvalidOperationException>(ex);
                Assert.Equal("[{ not json", File.ReadAllText(registry));
                Assert.DoesNotContain(auth.GetUsers(), u => u.Username == "newbie");
            }
            finally
            {
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        [Fact]
        public void AuthService_Should_Fail_Closed_When_No_Bootstrap_Accounts_Configured()
        {
            var emptyConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:StorageDirectory"] = Path.Combine(Path.GetTempPath(), "auth_empty_" + Guid.NewGuid().ToString("N")) })
                .Build();
            var auth = new AuthService(NullLogger<AuthService>.Instance, emptyConfig);

            Assert.Empty(auth.GetUsers());
            Assert.Null(auth.Authenticate(new LoginRequest { Username = "admin", Password = "admin" }));
            Assert.Null(auth.Authenticate(new LoginRequest { Username = "admin", Password = "admin123" }));
            Assert.Null(auth.Authenticate(new LoginRequest { Username = "admin", Password = "TumAdmin2026!#" }));
            Assert.Null(auth.Authenticate(new LoginRequest { Username = "analyst", Password = "analyst123" }));
            Assert.Null(auth.Authenticate(new LoginRequest { Username = "analyst", Password = "TumAnalyst2026!#" }));
            Assert.Null(auth.Authenticate(new LoginRequest { Username = "auditor", Password = "auditor123" }));
            Assert.Null(auth.Authenticate(new LoginRequest { Username = "auditor", Password = "TumAuditor2026!#" }));
        }

        [Fact]
        public async Task HttpPipeline_Should_RateLimit_Anonymous_Login_Attempts()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "rate_limit_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            WebApplication? app = null;
            try
            {
                var builder = WebApplication.CreateBuilder();
                builder.WebHost.UseUrls("http://127.0.0.1:0");
                builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = testDir,
                    ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_fast_test",
                    ["Auth:SigningKey"] = "integration-test-signing-key-32-bytes-minimum",
                    ["Auth:AdminPassword"] = "IntegrationAdmin!2026",
                    ["Auth:RateLimitPerMinute"] = "2"
                });

                builder.Services.AddSiemInfrastructure(builder.Configuration);
                builder.Services.AddMvcCore().AddApplicationPart(typeof(AuthController).Assembly);

                app = builder.Build();
                app.UseSiemPipeline();

                await app.StartAsync();

                using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
                var loginPayload = new StringContent(
                    "{\"username\":\"admin\",\"password\":\"WrongPass\"}",
                    Encoding.UTF8,
                    "application/json");

                var first = await client.PostAsync("/api/auth/login", loginPayload);
                Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);

                var secondPayload = new StringContent(
                    "{\"username\":\"admin\",\"password\":\"WrongPass\"}",
                    Encoding.UTF8,
                    "application/json");
                var second = await client.PostAsync("/api/auth/login", secondPayload);
                Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);

                var thirdPayload = new StringContent(
                    "{\"username\":\"admin\",\"password\":\"WrongPass\"}",
                    Encoding.UTF8,
                    "application/json");
                var third = await client.PostAsync("/api/auth/login", thirdPayload);
                Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
                Assert.Equal("application/problem+json", third.Content.Headers.ContentType?.MediaType);
            }
            finally
            {
                if (app != null)
                {
                    await app.StopAsync();
                    await app.DisposeAsync();
                }

                if (Directory.Exists(testDir))
                {
                    Directory.Delete(testDir, recursive: true);
                }
            }
        }

        [Fact]
        public void AuthService_Should_Enforce_Token_Expiration_And_Revocation()
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 27, 12, 0, 0, TimeSpan.Zero));
            var users = new[]
            {
                new AuthBootstrapUser
                {
                    Username = "secops",
                    Password = "UnitTestPassword!99",
                    FullName = "SecOps Engineer",
                    Role = "SOCAnalyst",
                    Department = "SOC"
                }
            };

            var auth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                users,
                signingKey: Encoding.UTF8.GetBytes("test-hmac-key-material-32-bytes-minimum"),
                timeProvider: clock,
                tokenLifetimeSeconds: 120);

            var login = auth.Authenticate(new LoginRequest { Username = "secops", Password = "UnitTestPassword!99" });
            Assert.NotNull(login);
            Assert.NotNull(auth.ValidateToken(login.Token));

            // Advance past lifetime -> must fail validation
            clock.Advance(TimeSpan.FromSeconds(121));
            Assert.Null(auth.ValidateToken(login.Token));

            // Issue fresh token and revoke via RevokeToken -> must fail validation immediately
            var freshLogin = auth.Authenticate(new LoginRequest { Username = "secops", Password = "UnitTestPassword!99" });
            Assert.NotNull(freshLogin);
            Assert.NotNull(auth.ValidateToken(freshLogin.Token));
            Assert.True(auth.RevokeToken($"Bearer {freshLogin.Token}"));
            Assert.Null(auth.ValidateToken(freshLogin.Token));
        }

        [Fact]
        public async Task BearerTokenAuthenticationHandler_Should_Populate_Claims_And_Reject_Invalid_Tokens()
        {
            var auth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                new[]
                {
                    new AuthBootstrapUser
                    {
                        Username = "admin",
                        Password = "AdminTestPassword!99",
                        FullName = "Admin User",
                        Role = "Administrator",
                        Department = "SecOps"
                    }
                });

            var login = auth.Authenticate(new LoginRequest { Username = "admin", Password = "AdminTestPassword!99" });
            Assert.NotNull(login);

            var scheme = new AuthenticationScheme(
                BearerAuthenticationDefaults.AuthenticationScheme,
                BearerAuthenticationDefaults.AuthenticationScheme,
                typeof(BearerTokenAuthenticationHandler));

            // 1. Valid token -> Success with NameIdentifier, Name, Role ("Administrator" + "Admin")
            var handlerValid = new BearerTokenAuthenticationHandler(
                new StaticOptionsMonitor<AuthenticationSchemeOptions>(new AuthenticationSchemeOptions()),
                NullLoggerFactory.Instance,
                UrlEncoder.Default,
                auth);

            var validContext = new DefaultHttpContext();
            validContext.Request.Headers.Authorization = $"Bearer {login.Token}";
            await handlerValid.InitializeAsync(scheme, validContext);
            var validResult = await handlerValid.AuthenticateAsync();

            Assert.True(validResult.Succeeded);
            Assert.NotNull(validResult.Principal);
            Assert.Equal("admin", validResult.Principal.FindFirstValue(ClaimTypes.NameIdentifier));
            Assert.Equal("admin", validResult.Principal.FindFirstValue(ClaimTypes.Name));
            Assert.True(validResult.Principal.IsInRole("Administrator"));
            Assert.True(validResult.Principal.IsInRole("Admin"));

            // 2. Missing header -> NoResult
            var handlerMissing = new BearerTokenAuthenticationHandler(
                new StaticOptionsMonitor<AuthenticationSchemeOptions>(new AuthenticationSchemeOptions()),
                NullLoggerFactory.Instance,
                UrlEncoder.Default,
                auth);
            await handlerMissing.InitializeAsync(scheme, new DefaultHttpContext());
            var missingResult = await handlerMissing.AuthenticateAsync();
            Assert.True(missingResult.None);

            // 3. Invalid token -> Fail
            var handlerInvalid = new BearerTokenAuthenticationHandler(
                new StaticOptionsMonitor<AuthenticationSchemeOptions>(new AuthenticationSchemeOptions()),
                NullLoggerFactory.Instance,
                UrlEncoder.Default,
                auth);
            var invalidContext = new DefaultHttpContext();
            invalidContext.Request.Headers.Authorization = "Bearer tampered.token";
            await handlerInvalid.InitializeAsync(scheme, invalidContext);
            var invalidResult = await handlerInvalid.AuthenticateAsync();
            Assert.False(invalidResult.Succeeded);
            Assert.NotNull(invalidResult.Failure);
        }

        [Fact]
        public void All_Controllers_Should_Enforce_Expected_Authorize_And_AllowAnonymous_Attributes()
        {
            Type[] protectedControllers =
            {
                typeof(InfraController),
                typeof(DatasetController),
                typeof(DeploymentController),
                typeof(GovernorController),
                typeof(LogsController),
                typeof(ReceiptsController),
                typeof(SigmaController),
                typeof(DashboardController),
                typeof(FileTracingController),
                typeof(AiController),
                typeof(ComplianceController),
                typeof(UsersController),
                typeof(AlertsController),
                typeof(SettingsController),
                typeof(AgentsController),
                typeof(IncidentsController)
            };

            foreach (var controller in protectedControllers)
            {
                Assert.NotNull(controller.GetCustomAttribute<AuthorizeAttribute>());
            }

            Assert.Contains(
                typeof(UsersController).GetMethod(nameof(UsersController.CreateUser))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.UsersManage);
            Assert.Null(typeof(DatasetController).GetMethod("PurgeForProduction"));   // the WORM ledger has no runtime purge
            Assert.Contains(
                typeof(InfraController).GetMethod(nameof(InfraController.ExecuteCommand))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.InfraOperate);
            Assert.Contains(
                typeof(InfraController).GetMethod(nameof(InfraController.Scale))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.InfraOperate);
            Assert.Contains(
                typeof(SigmaController).GetMethod(nameof(SigmaController.RegisterRule))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.RulesWrite);
            Assert.Contains(
                typeof(SigmaController).GetMethod(nameof(SigmaController.DeleteRule))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.RulesDelete);
            Assert.Contains(
                typeof(SigmaController).GetMethod(nameof(SigmaController.UploadRules))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.RulesWrite);
            Assert.Contains(
                typeof(SigmaController).GetMethod(nameof(SigmaController.ToggleRule))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.RulesWrite);
            Assert.Contains(
                typeof(AiController).GetMethod(nameof(AiController.UpdateConfig))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.AiConfigure);
            Assert.Contains(
                typeof(AiController).GetMethod(nameof(AiController.TestConnection))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.AiConfigure);
            Assert.Contains(
                typeof(ComplianceController).GetMethod(nameof(ComplianceController.UpdatePolicy))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.ComplianceWrite);
            Assert.Contains(
                typeof(SettingsController).GetMethod(nameof(SettingsController.UpdateSystemSettings))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.SettingsManage);
            Assert.Contains(
                typeof(AgentsController).GetMethod(nameof(AgentsController.EnrollAgent))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.AgentsManage);
            Assert.Contains(
                typeof(IncidentsController).GetMethod(nameof(IncidentsController.DeleteIncident))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.IncidentsDelete);

            Assert.NotNull(typeof(AuthController).GetMethod(nameof(AuthController.Login))!.GetCustomAttribute<AllowAnonymousAttribute>());
            Assert.NotNull(typeof(AuthController).GetMethod(nameof(AuthController.GetCurrentUser))!.GetCustomAttribute<AuthorizeAttribute>());
            Assert.NotNull(typeof(AuthController).GetMethod(nameof(AuthController.Logout))!.GetCustomAttribute<AuthorizeAttribute>());
            Assert.NotNull(typeof(StatusController).GetMethod(nameof(StatusController.GetStatus))!.GetCustomAttribute<AllowAnonymousAttribute>());
        }

        [Fact]
        public async Task HttpPipeline_Should_Enforce_401_403_Logout_Revocation_And_Security_Headers()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "http_pipeline_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            WebApplication? app = null;
            try
            {
                var builder = WebApplication.CreateBuilder();
                builder.WebHost.UseUrls("http://127.0.0.1:0");
                builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = testDir,
                    ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_fast_test",
                    ["Auth:SigningKey"] = "integration-test-signing-key-32-bytes-minimum",
                    ["Auth:AdminPassword"] = "IntegrationAdmin!2026",
                    ["Auth:AnalystPassword"] = "IntegrationAnalyst!2026"
                });

                builder.Services.AddSiemInfrastructure(builder.Configuration);
                builder.Services.AddMvcCore().AddApplicationPart(typeof(AuthController).Assembly);

                app = builder.Build();
                app.UseSiemPipeline();

                await app.StartAsync();

                var address = app.Urls.First();
                using var client = new HttpClient { BaseAddress = new Uri(address) };

                // 1. Anonymous endpoints succeed and CORS does not reflect untrusted origin
                var statusReq = new HttpRequestMessage(HttpMethod.Get, "/api/status");
                statusReq.Headers.Add("Origin", "https://evil.example.com");
                var statusResp = await client.SendAsync(statusReq);
                Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
                Assert.True(statusResp.Headers.Contains("Content-Security-Policy"));
                Assert.Equal("nosniff", statusResp.Headers.GetValues("X-Content-Type-Options").Single());
                Assert.False(statusResp.Headers.Contains("Access-Control-Allow-Origin"));

                var allowedCorsReq = new HttpRequestMessage(HttpMethod.Get, "/api/status");
                allowedCorsReq.Headers.Add("Origin", "http://localhost:5173");
                var allowedCorsResp = await client.SendAsync(allowedCorsReq);
                Assert.Equal("http://localhost:5173", allowedCorsResp.Headers.GetValues("Access-Control-Allow-Origin").Single());

                // 2. Protected endpoints reject unauthenticated requests with 401
                string[] protectedGets =
                {
                    "/api/logs/live",
                    "/api/dashboard/summary",
                    "/api/infra/nodes",
                    "/api/dataset/catalog",
                    "/api/deployment/presets",
                    "/api/governor/status",
                    "/api/v1/receipts/root",
                    "/api/sigma/rules",
                    "/api/ebpf/files/status",
                    "/api/auth/me"
                };

                foreach (var path in protectedGets)
                {
                    var resp = await client.GetAsync(path);
                    Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
                }

                // 3. Login as SOCAnalyst -> allowed on [Authorize], forbidden (403) on [Authorize(Roles = "Admin")]
                var analystLogin = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
                {
                    Username = "analyst",
                    Password = "IntegrationAnalyst!2026"
                });
                Assert.Equal(HttpStatusCode.OK, analystLogin.StatusCode);
                var analystPayload = await analystLogin.Content.ReadFromJsonAsync<LoginResponse>();
                Assert.NotNull(analystPayload);

                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", analystPayload.Token);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/logs/live")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/infra/orchestrate/command", new HostCommandRequest { Command = "uptime" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/infra/orchestrate/scale", new CloudScaleRequest { Provider = CloudProviderType.AwsEc2 })).StatusCode);
                Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsync("/api/dataset/purge", null)).StatusCode);

                var registerRuleReq = new HttpRequestMessage(HttpMethod.Post, "/api/sigma/rules")
                {
                    Content = new StringContent("title: t\n", Encoding.UTF8, "text/plain")
                };
                Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(registerRuleReq)).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync("/api/sigma/rules/nonexistent")).StatusCode);

                // 4. Logout revokes token -> subsequent request returns 401
                var logoutResp = await client.PostAsync("/api/auth/logout", null);
                Assert.Equal(HttpStatusCode.OK, logoutResp.StatusCode);
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/logs/live")).StatusCode);

                // 5. Login as Administrator -> allowed on [Authorize(Roles = "Admin")]
                client.DefaultRequestHeaders.Authorization = null;
                var adminLogin = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
                {
                    Username = "admin",
                    Password = "IntegrationAdmin!2026"
                });
                Assert.Equal(HttpStatusCode.OK, adminLogin.StatusCode);
                var adminPayload = await adminLogin.Content.ReadFromJsonAsync<LoginResponse>();
                Assert.NotNull(adminPayload);

                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminPayload.Token);
                var adminCmdResp = await client.PostAsJsonAsync("/api/infra/orchestrate/command", new HostCommandRequest { Command = "uptime" });
                Assert.Equal(HttpStatusCode.OK, adminCmdResp.StatusCode);
                var cmdResult = await adminCmdResp.Content.ReadFromJsonAsync<HostCommandResult>();
                Assert.NotNull(cmdResult);
                Assert.True(cmdResult.Success);
            }
            finally
            {
                if (app != null)
                {
                    await app.StopAsync();
                    await app.DisposeAsync();
                }

                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task DatasetIngestionService_Should_Align_Catalog_Counts()
        {
            string testDir = CreateTempStorageDirectory();

            try
            {
                var datasetService = CreateDatasetIngestionService(testDir);

                // Catalog RecordCount must match actual generated records
                var catalog = datasetService.GetCatalog();
                Assert.NotEmpty(catalog.Datasets);

                foreach (var item in catalog.Datasets)
                {
                    var loadItemResult = await datasetService.LoadDatasetAsync(new LoadDatasetRequest { DatasetId = item.Id, Limit = int.MaxValue });
                    Assert.True(loadItemResult.Success);
                    Assert.Equal(item.RecordCount, loadItemResult.IngestedCount);
                }
            }
            finally
            {
                DeleteTempStorageDirectory(testDir);
            }
        }

        private static string CreateTempStorageDirectory()
        {
            string dir = Path.Combine(Path.GetTempPath(), "dataset_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return dir;
        }

        private static void DeleteTempStorageDirectory(string dir)
        {
            if (Directory.Exists(dir))
            {
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        private static DatasetIngestionService CreateDatasetIngestionService(string storageDir)
        {
            var tumOptions = new TumLogOptions { StorageDirectory = storageDir };
            var storage = new TamperProofLogChain(tumOptions);
            var piiSanitizer = new TumPiiSanitizer();
            var threatDetector = new TumThreatDetector();
            var leakDetector = new OutboundLeakDetector(piiSanitizer, tumOptions);
            var endpointRegistry = new EndpointRegistry();
            var dispatcher = new LogSinkDispatcher(tumOptions, storage);
            var engine = new TumLogEngine(piiSanitizer, threatDetector, leakDetector, storage, dispatcher, endpointRegistry, tumOptions);

            var sigmaEngine = new SigmaRuleEngine();
            var riskEngine = new DynamicRiskEngine();
            var analytics = new ThreatAnalyticsEngine(storage, sigmaEngine, null, tumOptions);
            var alertDispatcher = new AlertDispatcher(Array.Empty<AlertChannelConfig>());
            var siemOptions = Options.Create(new SiemServerOptions { StorageDirectory = storageDir });

            var pipeline = new EventIngestionPipeline(engine, sigmaEngine, riskEngine, analytics, alertDispatcher, siemOptions, NullLogger<EventIngestionPipeline>.Instance);
            return new DatasetIngestionService(pipeline, storage, siemOptions, NullLogger<DatasetIngestionService>.Instance);
        }

        [Fact]
        public void SigmaController_Should_List_And_Delete_Rules()
        {
            var sigmaEngine = new SigmaRuleEngine();
            var options = Options.Create(new SiemServerOptions { RulesDirectory = "nonexistent_rules_dir" });
            var loader = new SigmaRuleLoaderService(sigmaEngine, options, NullLogger<SigmaRuleLoaderService>.Instance);

            string yaml = @"
title: Controller Inventory Test Rule
id: 99990000-1111-2222-3333-444455556666
status: stable
description: Detects test marker
level: high
tags:
    - attack.execution
    - attack.t1059
detection:
    selection:
        PayloadSanitized|contains: 'CTRL_TEST_MARKER'
    condition: selection
";
            loader.RegisterFromYaml(yaml);

            var controller = new SigmaController(sigmaEngine, loader);
            var listOk = Assert.IsType<OkObjectResult>(controller.GetRulesSummary());
            var summary = Assert.IsType<SigmaRulesCountResponse>(listOk.Value);

            Assert.Equal(1, summary.ActiveRuleCount);
            Assert.Single(summary.Rules);
            Assert.Equal("99990000-1111-2222-3333-444455556666", summary.Rules[0].Id);
            Assert.Equal("Controller Inventory Test Rule", summary.Rules[0].Title);
            Assert.Equal("high", summary.Rules[0].Level);
            Assert.Contains("T1059", summary.Rules[0].MitreTechniques);

            var deleteOk = Assert.IsType<OkObjectResult>(controller.DeleteRule("99990000-1111-2222-3333-444455556666"));
            var deletePayload = Assert.IsType<DeleteSigmaRuleResponse>(deleteOk.Value);
            Assert.Equal("99990000-1111-2222-3333-444455556666", deletePayload.RuleId);
            Assert.Equal(0, deletePayload.ActiveRuleCount);

            Assert.IsType<NotFoundObjectResult>(controller.DeleteRule("99990000-1111-2222-3333-444455556666"));
        }

        [Fact]
        public void SigmaRuleLoaderService_ImportFromFiles_SupportsYamlJsonZip_AndRejectsInvalidFiles()
        {
            var sigmaEngine = new SigmaRuleEngine();
            var options = Options.Create(new SiemServerOptions { RulesDirectory = "nonexistent_rules_dir" });
            var loader = new SigmaRuleLoaderService(sigmaEngine, options, NullLogger<SigmaRuleLoaderService>.Instance);

            string yamlDoc = @"
title: Uploaded YAML Rule
id: upload-yaml-1
level: high
detection:
  selection:
    PayloadSanitized|contains: 'YAML_UPLOAD_MARKER'
  condition: selection
";
            string jsonDoc = @"{
  ""id"": ""upload-json-1"",
  ""title"": ""Uploaded JSON Rule"",
  ""level"": ""critical"",
  ""detection"": {
    ""selection"": {
      ""RequestPath|contains"": ""/admin/debug""
    },
    ""condition"": ""selection""
  }
}";
            string unmappedYaml = @"
title: Unmapped Field Rule
id: upload-bad-1
level: high
detection:
  selection:
    UnknownKernelField|contains: 'nope'
  condition: selection
";

            using var zipStream = new MemoryStream();
            using (var archive = new System.IO.Compression.ZipArchive(zipStream, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = archive.CreateEntry("pack/zip_rule.yml");
                using var writer = new StreamWriter(entry.Open());
                writer.Write(@"
title: Zipped Sigma Rule
id: upload-zip-1
level: medium
detection:
  selection:
    EventName: 'AUTH.BRUTEFORCE'
  condition: selection
");
            }
            zipStream.Position = 0;

            using var yamlStream = new MemoryStream(Encoding.UTF8.GetBytes(yamlDoc));
            using var jsonStream = new MemoryStream(Encoding.UTF8.GetBytes(jsonDoc));
            using var badFieldStream = new MemoryStream(Encoding.UTF8.GetBytes(unmappedYaml));
            using var exeStream = new MemoryStream(Encoding.UTF8.GetBytes("binary"));

            var result = loader.ImportFromFiles(new (string FileName, Stream Content)[]
            {
                ("custom.yml", yamlStream),
                ("rules.json", jsonStream),
                ("bundle.zip", zipStream),
                ("broken.yaml", badFieldStream),
                ("malware.exe", exeStream)
            });

            Assert.Equal(3, result.ImportedCount);
            Assert.Equal(2, result.FailedCount);
            Assert.Equal(3, result.ActiveRuleCount);
            Assert.Contains(result.Imported, r => r.RuleId == "upload-yaml-1");
            Assert.Contains(result.Imported, r => r.RuleId == "upload-json-1");
            Assert.Contains(result.Imported, r => r.RuleId == "upload-zip-1");
            Assert.Contains(result.Errors, e => e.SourceFile == "broken.yaml");
            Assert.Contains(result.Errors, e => e.SourceFile == "malware.exe");
        }

        [Fact]
        public void AddSiemInfrastructure_Should_Resolve_Phase3To5_Services_And_Enforce_Controller_Auth()
        {
            string tempStorage = Path.Combine(Path.GetTempPath(), "siem_arch_di_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempStorage);

            try
            {
                var builder = WebApplication.CreateBuilder(new WebApplicationOptions
                {
                    EnvironmentName = "Development",
                    ContentRootPath = tempStorage
                });
                builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = tempStorage,
                    ["Siem:Auth:SigningKey"] = "Test-Architecture-DI-Signing-Key-32Bytes!"
                });
                builder.WebHost.UseDefaultServiceProvider(opts =>
                {
                    opts.ValidateOnBuild = true;
                    opts.ValidateScopes = true;
                });
                builder.Services.AddSiemInfrastructure(builder.Configuration);

                using var app = builder.Build();
                var provider = app.Services;

                var decoderPipeline = provider.GetRequiredService<ILogDecoderPipeline>();
                Assert.True(decoderPipeline.RegisteredDecoders.Count >= 5);

                var postureService = provider.GetRequiredService<IPostureAndCveService>();
                var scaReport = postureService.EvaluateScaBaseline();
                Assert.True(scaReport.TotalControls >= 8);

                Assert.NotNull(typeof(DecodersController).GetCustomAttribute<AuthorizeAttribute>());
                Assert.NotNull(typeof(PostureController).GetCustomAttribute<AuthorizeAttribute>());
                Assert.NotNull(typeof(AgentIngestController).GetCustomAttribute<AllowAnonymousAttribute>());

                var ingestAction = typeof(AgentIngestController).GetMethod(nameof(AgentIngestController.IngestEvents));
                Assert.NotNull(ingestAction);
            }
            finally
            {
                if (Directory.Exists(tempStorage))
                {
                    try { Directory.Delete(tempStorage, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task Compliance_Persistence_WormCount_StartupCorruption_StatusRateLimit_And_503_Should_Hold()
        {
            string testDir = CreateTempStorageDirectory();
            try
            {
                // 1. Compliance policy persistence across ComplianceController restart + CheckedEntries > 500
                var opts1 = new TumLogOptions { StorageDirectory = testDir, EnableAutoPiiMasking = true, WormRetentionDays = 90 };
                var chain = new TamperProofLogChain(opts1);
                var pii = new TumPiiSanitizer();
                var controller1 = new ComplianceController(opts1, pii, chain);

                var putRes = await controller1.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    EnableAutoPiiMasking = false,
                    WormRetentionDays = 365,
                    NtpServerHost = "time.nist.gov",
                    MaskThaiNationalId = false
                }, CancellationToken.None);
                Assert.IsType<OkObjectResult>(putRes);

                var opts2 = new TumLogOptions { StorageDirectory = testDir, EnableAutoPiiMasking = true, WormRetentionDays = 90 };
                Tum.Trust.Security.Infrastructure.Logging.CompliancePolicyPersistence.ApplyIfPresent(opts2);
                var controller2 = new ComplianceController(opts2, pii, chain);
                var getRes = Assert.IsType<OkObjectResult>(await controller2.GetPolicy(CancellationToken.None));
                var loadedPolicy = Assert.IsType<CompliancePolicyResponse>(getRes.Value);
                Assert.False(loadedPolicy.EnableAutoPiiMasking);
                Assert.Equal(365, loadedPolicy.WormRetentionDays);
                Assert.Equal("time.nist.gov", loadedPolicy.NtpServerHost);

                for (int i = 0; i < 550; i++)
                {
                    await chain.AppendEntryAsync(new TumLogEntry
                    {
                        EventName = "WORM.COUNT.TEST",
                        Category = LogCategory.AuditTrail,
                        PayloadSanitized = $"Entry {i}"
                    });
                }

                var verifyRes = Assert.IsType<OkObjectResult>(await controller2.VerifyWormChain(CancellationToken.None));
                var verifyDto = Assert.IsType<WormVerifyResponse>(verifyRes.Value);
                Assert.True(verifyDto.ChainIntact);
                Assert.Equal(550, verifyDto.CheckedEntries);

                // 2. Truncated/corrupt non-empty line in persisted ledger triggers startup corruption detection
                string ledgerFile = Directory.GetFiles(testDir, "tumlog_*.jsonl").Single();
                await File.AppendAllTextAsync(ledgerFile, "{corrupt-truncated-line\n");
                var restartedChain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = testDir });
                Assert.False(await restartedChain.VerifyChainIntegrityAsync());

                // 3. StatusController.GetStatus enforces StatusRateLimitPolicyName
                var statusMethod = typeof(StatusController).GetMethod(nameof(StatusController.GetStatus));
                var rateLimitAttr = statusMethod!.GetCustomAttribute<Microsoft.AspNetCore.RateLimiting.EnableRateLimitingAttribute>();
                Assert.NotNull(rateLimitAttr);
                Assert.Equal(ServiceCollectionExtensions.StatusRateLimitPolicyName, rateLimitAttr!.PolicyName);

                // 4. GlobalExceptionMiddleware maps ControlPlanePersistenceException to HTTP 503
                var middleware = new Tum.Siem.Server.Middleware.GlobalExceptionMiddleware(
                    _ => throw new Tum.Siem.Domain.Configuration.ControlPlanePersistenceException("PostgreSQL unavailable"),
                    NullLogger<Tum.Siem.Server.Middleware.GlobalExceptionMiddleware>.Instance,
                    new TestHostEnvironment { EnvironmentName = "Production" });
                var httpContext = new DefaultHttpContext();
                httpContext.Response.Body = new MemoryStream();
                await middleware.InvokeAsync(httpContext);
                Assert.Equal(StatusCodes.Status503ServiceUnavailable, httpContext.Response.StatusCode);

                // 5. Disabled local user with valid OIDC JWT access token fails closed on HTTP pipeline
                string oidcDir = CreateTempStorageDirectory();
                WebApplication? oidcApp = null;
                try
                {
                    var oidcBuilder = WebApplication.CreateBuilder();
                    oidcBuilder.WebHost.UseUrls("http://127.0.0.1:0");
                    oidcBuilder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["Siem:StorageDirectory"] = oidcDir,
                        ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_fast_test",
                        ["Oidc:Issuer"] = "https://siem.tum.local",
                        ["Auth:SigningKey"] = "IntegrationTest-Signing-Key-Long-Secret-32-Bytes!!",
                        ["Auth:AdminPassword"] = "IntegrationAdmin!2026"
                    });
                    oidcBuilder.Services.AddSiemInfrastructure(oidcBuilder.Configuration);
                    oidcBuilder.Services.AddMvcCore().AddApplicationPart(typeof(UsersController).Assembly);
                    oidcApp = oidcBuilder.Build();
                    oidcApp.UseSiemPipeline();
                    await oidcApp.StartAsync();

                    var appAuth = oidcApp.Services.GetRequiredService<Tum.Siem.Application.Ports.Identity.IAuthService>();
                    var appOidc = oidcApp.Services.GetRequiredService<Tum.Siem.Application.Ports.Identity.IOidcProviderService>();
                    Assert.Null(appAuth.CreateUser(new Tum.Siem.Domain.Entities.Identity.CreateUserRequest
                    {
                        Username = "oidc.temp",
                        Password = "TempPassword!2026",
                        Role = Tum.Siem.Domain.Entities.Identity.AdminUserRoles.SocAnalyst
                    }, "admin").Error);

                    string verifier = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
                    string challenge = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
                    var authCodeRes = appOidc.AuthorizeWithCredentials(new Tum.Siem.Domain.Entities.Identity.OAuth2AuthorizeRequest
                    {
                        ClientId = Tum.Siem.Infrastructure.Identity.OidcProviderService.DefaultClientId,
                        RedirectUri = "http://localhost:5173/auth/callback",
                        ResponseType = "code",
                        CodeChallenge = challenge,
                        CodeChallengeMethod = "S256",
                        Username = "oidc.temp",
                        Password = "TempPassword!2026"
                    }, "https://siem.tum.local");
                    var tokRes = appOidc.ExchangeToken(new Tum.Siem.Domain.Entities.Identity.OAuth2TokenRequest
                    {
                        GrantType = "authorization_code",
                        Code = authCodeRes.Value!.Code,
                        ClientId = Tum.Siem.Infrastructure.Identity.OidcProviderService.DefaultClientId,
                        RedirectUri = "http://localhost:5173/auth/callback",
                        CodeVerifier = verifier
                    }, "https://siem.tum.local");

                    using var apiClient = new HttpClient { BaseAddress = new Uri(oidcApp.Urls.First()) };
                    apiClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokRes.Value!.AccessToken);
                    Assert.Equal(HttpStatusCode.OK, (await apiClient.GetAsync("/api/logs/live")).StatusCode);

                    Assert.Null(appAuth.UpdateUser("oidc.temp", new Tum.Siem.Domain.Entities.Identity.UpdateUserRequest { IsActive = false }, "admin").Error);
                    Assert.Equal(HttpStatusCode.Unauthorized, (await apiClient.GetAsync("/api/logs/live")).StatusCode);
                }
                finally
                {
                    if (oidcApp != null)
                    {
                        await oidcApp.StopAsync();
                        await oidcApp.DisposeAsync();
                    }

                    DeleteTempStorageDirectory(oidcDir);
                }
            }
            finally
            {
                DeleteTempStorageDirectory(testDir);
            }
        }
    }
}

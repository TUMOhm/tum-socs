// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Operations;

namespace Tum.Trust.Security.Tests;

public sealed class AdminSettingsTests
{
    private static readonly JsonSerializerOptions CamelCaseJsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static readonly string[] ExpectedCorsOrigins = ["https://soc.internal.example"];
    private sealed class CapturedWebhookRequest
    {
        public required HttpMethod Method { get; init; }
        public required Uri Uri { get; init; }
        public required string Body { get; init; }
    }

    private sealed class StubWebhookHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, string, CancellationToken, Task<HttpResponseMessage>> _responder;
        public List<CapturedWebhookRequest> Requests { get; } = new();

        public StubWebhookHttpMessageHandler(Func<HttpRequestMessage, string, CancellationToken, Task<HttpResponseMessage>> responder)
        {
            _responder = responder;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.Content != null
                ? await request.Content.ReadAsStringAsync(cancellationToken)
                : string.Empty;

            Requests.Add(new CapturedWebhookRequest
            {
                Method = request.Method,
                Uri = request.RequestUri!,
                Body = body
            });

            return await _responder(request, body, cancellationToken);
        }
    }

    private sealed class StubHttpClientFactory : IHttpClientFactory
    {
        private readonly HttpMessageHandler _handler;

        public StubHttpClientFactory(HttpMessageHandler handler) => _handler = handler;

        public HttpClient CreateClient(string name) => new(_handler, disposeHandler: false);
    }

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        if (Directory.Exists(dir))
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    private static UsersController CreateUsersControllerWithActor(IAuthService authService, string actorUsername, string role = "Administrator")
    {
        var controller = new UsersController(authService);
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, actorUsername),
            new(ClaimTypes.Name, actorUsername),
            new(ClaimTypes.Role, role)
        };
        if (string.Equals(role, "Administrator", StringComparison.OrdinalIgnoreCase))
        {
            claims.Add(new Claim(ClaimTypes.Role, "Admin"));
        }

        controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"))
            }
        };
        return controller;
    }

    // =========================================================================
    // 1. Users & RBAC Management Tests
    // =========================================================================

    [Fact]
    public void AuthService_UserCrud_Should_Persist_Across_Restart_And_Never_Expose_Credentials()
    {
        string dir = CreateTempDir("admin_users_crud");
        try
        {
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir,
                    ["Auth:SigningKey"] = "admin-tests-signing-key-at-least-32-bytes-long!!",
                    ["Auth:AdminPassword"] = "BootstrapAdmin#2026!"
                })
                .Build();

            var auth1 = new AuthService(NullLogger<AuthService>.Instance, config);

            // Create a new SOCAnalyst user
            var (created, createErr) = auth1.CreateUser(new CreateUserRequest
            {
                Username = "soc.jane",
                Password = "StrongPassword#2026",
                FullName = "Jane Responder",
                Role = "SOCAnalyst",
                Department = "Threat Hunting",
                IsActive = true
            });

            Assert.Null(createErr);
            Assert.NotNull(created);
            Assert.Equal("soc.jane", created.Username);
            Assert.Equal("SOCAnalyst", created.Role);
            Assert.True(created.IsActive);

            // Verify atomic registry file exists on disk
            string registryPath = Path.Combine(dir, "users_registry.json");
            Assert.True(File.Exists(registryPath));

            // Verify ManagedUserDto serialized JSON never contains password/salt/hash fields
            string dtoJson = JsonSerializer.Serialize(created, CamelCaseJsonOptions);
            Assert.DoesNotContain("password", dtoJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("salt", dtoJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("hash", dtoJson, StringComparison.OrdinalIgnoreCase);

            // Update user's profile and reset password
            var (updated, updateErr) = auth1.UpdateUser("soc.jane", new UpdateUserRequest
            {
                FullName = "Jane Lead Responder",
                Role = "ComplianceAuditor",
                Department = "Legal Sec 26",
                NewPassword = "RotatedPassword#99"
            }, actorUsername: "admin");

            Assert.Null(updateErr);
            Assert.NotNull(updated);
            Assert.Equal("ComplianceAuditor", updated.Role);
            Assert.Equal("Jane Lead Responder", updated.FullName);

            // Simulate server restart with fresh AuthService instance pointing to same storage directory
            var auth2 = new AuthService(NullLogger<AuthService>.Instance, config);
            var usersAfterRestart = auth2.GetUsers();
            Assert.Contains(usersAfterRestart, u => u.Username == "soc.jane" && u.Role == "ComplianceAuditor" && u.FullName == "Jane Lead Responder");

            // Old password fails; rotated password succeeds after restart
            Assert.Null(auth2.Authenticate(new LoginRequest { Username = "soc.jane", Password = "StrongPassword#2026" }));
            var loginAfterRestart = auth2.Authenticate(new LoginRequest { Username = "soc.jane", Password = "RotatedPassword#99" });
            Assert.NotNull(loginAfterRestart);
            Assert.Equal("ComplianceAuditor", loginAfterRestart.User.Role);

            // Delete non-admin user succeeds and persists across restart
            var (deleted, delErr) = auth2.DeleteUser("soc.jane", actorUsername: "admin");
            Assert.True(deleted);
            Assert.Null(delErr);

            var auth3 = new AuthService(NullLogger<AuthService>.Instance, config);
            Assert.DoesNotContain(auth3.GetUsers(), u => u.Username == "soc.jane");
            Assert.Null(auth3.Authenticate(new LoginRequest { Username = "soc.jane", Password = "RotatedPassword#99" }));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void AuthService_Should_Reject_Inactive_User_Login_And_Invalidate_Existing_Token()
    {
        var auth = AuthService.CreateWithUsers(
            NullLogger<AuthService>.Instance,
            new[]
            {
                new AuthBootstrapUser
                {
                    Username = "admin",
                    Password = "AdminPassword!2026",
                    FullName = "Admin",
                    Role = "Administrator"
                },
                new AuthBootstrapUser
                {
                    Username = "analyst1",
                    Password = "AnalystPassword!2026",
                    FullName = "Analyst One",
                    Role = "SOCAnalyst"
                }
            },
            storageDirectory: null);

        var initialLogin = auth.Authenticate(new LoginRequest { Username = "analyst1", Password = "AnalystPassword!2026" });
        Assert.NotNull(initialLogin);
        Assert.NotNull(auth.ValidateToken(initialLogin.Token));

        // Deactivate analyst1
        var (deactivated, err) = auth.UpdateUser("analyst1", new UpdateUserRequest { IsActive = false }, actorUsername: "admin");
        Assert.Null(err);
        Assert.NotNull(deactivated);
        Assert.False(deactivated.IsActive);

        // Inactive user cannot authenticate AND previously issued token fails closed
        Assert.Null(auth.Authenticate(new LoginRequest { Username = "analyst1", Password = "AnalystPassword!2026" }));
        Assert.Null(auth.ValidateToken(initialLogin.Token));
    }

    [Fact]
    public void AuthService_And_UsersController_Should_Enforce_FailClosed_SelfDelete_And_LastAdmin_Guards()
    {
        var auth = AuthService.CreateWithUsers(
            NullLogger<AuthService>.Instance,
            new[]
            {
                new AuthBootstrapUser
                {
                    Username = "admin",
                    Password = "AdminPassword!2026",
                    FullName = "Sole Admin",
                    Role = "Administrator"
                }
            },
            storageDirectory: null);

        var controller = CreateUsersControllerWithActor(auth, actorUsername: "admin");

        // 1. Cannot delete self (even with another admin present, let's check self-delete first)
        var selfDelResult = Assert.IsType<BadRequestObjectResult>(controller.DeleteUser("admin"));
        var selfDelProblem = Assert.IsType<ProblemDetails>(selfDelResult.Value);
        Assert.Contains("currently authenticated", selfDelProblem.Detail!, StringComparison.OrdinalIgnoreCase);

        // 2. Cannot delete the last active Administrator (even if actor is different/system)
        var (lastAdminDel, lastAdminDelErr) = auth.DeleteUser("admin", actorUsername: "other_actor");
        Assert.False(lastAdminDel);
        Assert.Contains("last active Administrator", lastAdminDelErr!, StringComparison.OrdinalIgnoreCase);

        // 3. Cannot deactivate the last active Administrator
        var deactivateResult = Assert.IsType<BadRequestObjectResult>(controller.UpdateUser("admin", new UpdateUserRequest { IsActive = false }));
        var deactivateProblem = Assert.IsType<ProblemDetails>(deactivateResult.Value);
        Assert.Contains("last active Administrator", deactivateProblem.Detail!, StringComparison.OrdinalIgnoreCase);

        // 4. Cannot demote the last active Administrator
        var demoteResult = Assert.IsType<BadRequestObjectResult>(controller.UpdateUser("admin", new UpdateUserRequest { Role = "SOCAnalyst" }));
        var demoteProblem = Assert.IsType<ProblemDetails>(demoteResult.Value);
        Assert.Contains("last active Administrator", demoteProblem.Detail!, StringComparison.OrdinalIgnoreCase);

        // 5. Validation checks: short password, invalid role, invalid username, duplicate username -> 409 Conflict
        Assert.IsType<BadRequestObjectResult>(controller.CreateUser(new CreateUserRequest
        {
            Username = "valid_user",
            Password = "short",
            Role = "SOCAnalyst"
        }));

        Assert.IsType<BadRequestObjectResult>(controller.CreateUser(new CreateUserRequest
        {
            Username = "valid_user",
            Password = "ValidPassword!2026",
            Role = "SuperHacker"
        }));

        Assert.IsType<BadRequestObjectResult>(controller.CreateUser(new CreateUserRequest
        {
            Username = "ab",
            Password = "ValidPassword!2026",
            Role = "SOCAnalyst"
        }));

        Assert.IsType<ConflictObjectResult>(controller.CreateUser(new CreateUserRequest
        {
            Username = "ADMIN",
            Password = "ValidPassword!2026",
            Role = "SOCAnalyst"
        }));

        // 6. Add a second active Administrator -> now first admin can be demoted or deleted by second admin
        var createdAdmin2 = Assert.IsType<CreatedResult>(controller.CreateUser(new CreateUserRequest
        {
            Username = "admin2",
            Password = "Admin2Password!2026",
            FullName = "Backup Admin",
            Role = "Administrator",
            IsActive = true
        }));
        Assert.Equal(StatusCodes.Status201Created, createdAdmin2.StatusCode);

        var controllerAsAdmin2 = CreateUsersControllerWithActor(auth, actorUsername: "admin2");
        var delFirstAdmin = Assert.IsType<OkObjectResult>(controllerAsAdmin2.DeleteUser("admin"));
        var delPayload = Assert.IsType<DeleteUserResponse>(delFirstAdmin.Value);
        Assert.True(delPayload.Deleted);
        Assert.Equal("admin", delPayload.Username);

        // Deleting nonexistent user returns 404 NotFound
        Assert.IsType<NotFoundObjectResult>(controllerAsAdmin2.DeleteUser("ghost_user"));
        Assert.IsType<NotFoundObjectResult>(controllerAsAdmin2.UpdateUser("ghost_user", new UpdateUserRequest { FullName = "Ghost" }));
    }

    // =========================================================================
    // 2. Alert Channels Management, Masking, SSRF & Live Test Dispatch
    // =========================================================================

    [Fact]
    public void AlertChannelManager_Should_Support_Crud_Persistence_And_UrlMasking()
    {
        string dir = CreateTempDir("alert_channels_crud");
        try
        {
            var tumOptions = new TumLogOptions { StorageDirectory = dir };
            var handler = new StubWebhookHttpMessageHandler((_, _, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
            var service1 = new AlertChannelManagerService(tumOptions, new StubHttpClientFactory(handler));

            const string rawSecretWebhook = "https://discord.com/api/webhooks/123456789012345678/UltraSecretWebhookToken998877";
            var (created, err) = service1.CreateChannel(new CreateAlertChannelRequest
            {
                Name = "SOC Critical Discord",
                Type = "discord",
                EndpointUrl = rawSecretWebhook,
                Enabled = true,
                MinRiskScore = 80
            });

            Assert.Null(err);
            Assert.NotNull(created);
            Assert.Equal("discord", created.Type);
            Assert.Equal("https://discord.com/...998877", created.EndpointUrlMasked);
            Assert.DoesNotContain("UltraSecretWebhookToken", created.EndpointUrlMasked, StringComparison.Ordinal);

            // Persisted file exists
            Assert.True(File.Exists(Path.Combine(dir, "alert_channels.json")));

            // Reload across restart
            var service2 = new AlertChannelManagerService(tumOptions, new StubHttpClientFactory(handler));
            var list = service2.GetChannels();
            Assert.Single(list);
            Assert.Equal(created.Id, list[0].Id);
            Assert.Equal("https://discord.com/...998877", list[0].EndpointUrlMasked);

            // Update channel metadata without changing endpoint URL
            var (updated, updateErr) = service2.UpdateChannel(created.Id, new UpdateAlertChannelRequest
            {
                Name = "SOC Tier-1 Discord",
                MinRiskScore = 90,
                Enabled = false
            });
            Assert.Null(updateErr);
            Assert.NotNull(updated);
            Assert.Equal("SOC Tier-1 Discord", updated.Name);
            Assert.Equal(90, updated.MinRiskScore);
            Assert.False(updated.Enabled);
            Assert.Equal("https://discord.com/...998877", updated.EndpointUrlMasked);

            // Delete channel and verify persisted removal
            var (deleted, delErr) = service2.DeleteChannel(created.Id);
            Assert.True(deleted);
            Assert.Null(delErr);

            var service3 = new AlertChannelManagerService(tumOptions, new StubHttpClientFactory(handler));
            Assert.Empty(service3.GetChannels());
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://169.254.170.2/v2/credentials")]
    [InlineData("http://metadata.google.internal/computeMetadata/v1/")]
    [InlineData("http://[fd00:ec2::254]/latest/meta-data/")]
    [InlineData("http://[::ffff:169.254.169.254]/latest/meta-data/")]
    [InlineData("file:///etc/passwd")]
    [InlineData("ftp://hooks.example.com/alert")]
    public void AlertChannelManager_Should_Block_Ssrf_Metadata_And_Disallowed_Schemes(string blockedUrl)
    {
        string dir = CreateTempDir("alert_ssrf");
        try
        {
            var tumOptions = new TumLogOptions { StorageDirectory = dir };
            var handler = new StubWebhookHttpMessageHandler((_, _, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
            var service = new AlertChannelManagerService(tumOptions, new HttpClient(handler));

            var (channel, error) = service.CreateChannel(new CreateAlertChannelRequest
            {
                Name = "Blocked Target",
                Type = "webhook",
                EndpointUrl = blockedUrl
            });

            Assert.Null(channel);
            Assert.NotNull(error);
            Assert.Empty(service.GetChannels());
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task AlertChannelManager_TestChannelAsync_Should_Send_Formatted_Payloads_And_FailClosed_On_500()
    {
        string dir = CreateTempDir("alert_dispatch");
        try
        {
            var tumOptions = new TumLogOptions { StorageDirectory = dir };
            HttpStatusCode nextStatus = HttpStatusCode.OK;

            var handler = new StubWebhookHttpMessageHandler((_, _, _) =>
                Task.FromResult(new HttpResponseMessage(nextStatus)
                {
                    Content = new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json")
                }));

            var service = new AlertChannelManagerService(tumOptions, new HttpClient(handler));
            var controller = new AlertsController(service);

            var discordCreate = Assert.IsType<CreatedResult>(controller.CreateChannel(new CreateAlertChannelRequest
            {
                Name = "Discord Ops",
                Type = "discord",
                EndpointUrl = "https://discord.com/api/webhooks/111/secret_discord_token_123456"
            }));
            var discordDto = Assert.IsType<AlertChannelDto>(discordCreate.Value);

            var slackCreate = Assert.IsType<CreatedResult>(controller.CreateChannel(new CreateAlertChannelRequest
            {
                Name = "Slack Ops",
                Type = "slack",
                EndpointUrl = "https://hooks.slack.com/services/T00/B00/secret_slack_token_654321"
            }));
            var slackDto = Assert.IsType<AlertChannelDto>(slackCreate.Value);

            var webhookCreate = Assert.IsType<CreatedResult>(controller.CreateChannel(new CreateAlertChannelRequest
            {
                Name = "SOAR Webhook",
                Type = "webhook",
                EndpointUrl = "https://soar.example.org/api/v1/ingest/token_abcdef"
            }));
            var webhookDto = Assert.IsType<AlertChannelDto>(webhookCreate.Value);

            // 1. 200 OK for Discord -> { content }
            var discordTestOk = Assert.IsType<OkObjectResult>(await controller.TestChannel(discordDto.Id, CancellationToken.None));
            var discordRes = Assert.IsType<AlertChannelTestResponse>(discordTestOk.Value);
            Assert.True(discordRes.Success);
            Assert.Equal(200, discordRes.StatusCode);
            Assert.Contains("\"content\":", handler.Requests[0].Body, StringComparison.Ordinal);

            // 2. 200 OK for Slack -> { text }
            var slackTestOk = Assert.IsType<OkObjectResult>(await controller.TestChannel(slackDto.Id, CancellationToken.None));
            var slackRes = Assert.IsType<AlertChannelTestResponse>(slackTestOk.Value);
            Assert.True(slackRes.Success);
            Assert.Equal(200, slackRes.StatusCode);
            Assert.Contains("\"text\":", handler.Requests[1].Body, StringComparison.Ordinal);

            // 3. 200 OK for generic Webhook -> { source: "TUM-OpenSIEM", type: "TEST", timestampUtc }
            var webhookTestOk = Assert.IsType<OkObjectResult>(await controller.TestChannel(webhookDto.Id, CancellationToken.None));
            var webhookRes = Assert.IsType<AlertChannelTestResponse>(webhookTestOk.Value);
            Assert.True(webhookRes.Success);
            Assert.Equal(200, webhookRes.StatusCode);
            Assert.Contains("\"source\":\"TUM-OpenSIEM\"", handler.Requests[2].Body, StringComparison.Ordinal);
            Assert.Contains("\"type\":\"TEST\"", handler.Requests[2].Body, StringComparison.Ordinal);
            Assert.Contains("\"timestampUtc\":", handler.Requests[2].Body, StringComparison.Ordinal);

            // 4. 500 InternalServerError -> MUST fail closed (Success == false, StatusCode == 500)
            nextStatus = HttpStatusCode.InternalServerError;
            var failTestOk = Assert.IsType<OkObjectResult>(await controller.TestChannel(webhookDto.Id, CancellationToken.None));
            var failRes = Assert.IsType<AlertChannelTestResponse>(failTestOk.Value);
            Assert.False(failRes.Success);
            Assert.Equal(500, failRes.StatusCode);

            // 5. Non-existent channel test returns 404
            Assert.IsType<NotFoundObjectResult>(await controller.TestChannel("chn_missing", CancellationToken.None));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 3. System Settings GET/PUT Validation & Persistence
    // =========================================================================

    [Fact]
    public void SettingsController_Should_Validate_Bounds_Update_Live_Options_And_Persist_Across_Restart()
    {
        string dir = CreateTempDir("system_settings_test");
        try
        {
            var tumOptions1 = new TumLogOptions { StorageDirectory = dir };
            var siemOptions1 = Options.Create(new SiemServerOptions { StorageDirectory = dir });
            var controller1 = new SettingsController(tumOptions1, siemOptions1);

            // Initial GET returns defaults
            var getInitial = Assert.IsType<OkObjectResult>(controller1.GetSystemSettings());
            var initialDto = Assert.IsType<SystemSettingsDto>(getInitial.Value);
            Assert.Equal(90, initialDto.WormRetentionDays);
            Assert.Equal(70.0, initialDto.AlertRiskThreshold);
            Assert.Equal("AuditOnly", initialDto.DefenseMode);

            // Reject retention < 1 (technical lower bound)
            Assert.IsType<BadRequestObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 0,
                ConfirmRetentionShortening = true
            }));

            // Reject retention > 3650
            Assert.IsType<BadRequestObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 3651
            }));

            // Safeguard 1: Lowering retention without confirmation must fail closed
            Assert.IsType<BadRequestObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 30
            }));

            // A confirmation given for another decrease (the target was edited after ticking the box) is refused.
            Assert.IsType<ConflictObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 30,
                ConfirmRetentionShortening = true,
                ConfirmedFromRetentionDays = 90,
                ConfirmedToRetentionDays = 60
            }));

            // A confirmed 120->100 decrease must not silently apply as an increase from the current 90.
            Assert.IsType<ConflictObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 100,
                ConfirmRetentionShortening = true,
                ConfirmedFromRetentionDays = 120,
                ConfirmedToRetentionDays = 100
            }));

            // Warn-Only (default EnforcePolicyFloor=false): Lowering with a matching confirmation succeeds (200 OK) with warning
            var warnOnlyOk = Assert.IsType<OkObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 30,
                RetentionPolicyName = "Short Lab Policy",
                AdvisoryMinRetentionDays = 90,
                ConfirmRetentionShortening = true,
                ConfirmedFromRetentionDays = 90,
                ConfirmedToRetentionDays = 30
            }));
            var warnOnlyDto = Assert.IsType<SystemSettingsDto>(warnOnlyOk.Value);
            Assert.Equal(30, warnOnlyDto.WormRetentionDays);
            Assert.NotNull(warnOnlyDto.RetentionWarning);
            Assert.Equal("Gregorian UTC (tumlog_yyyyMMdd.jsonl)", warnOnlyDto.LedgerCalendarBasis);

            // Safeguard 4: Opt-in EnforcePolicyFloor=true rejects < AdvisoryMinRetentionDays
            Assert.IsType<BadRequestObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 30,
                AdvisoryMinRetentionDays = 90,
                EnforcePolicyFloor = true
            }));

            // Restore to 90 for subsequent assertions
            Assert.IsType<OkObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 90,
                EnforcePolicyFloor = false
            }));

            // Reject alertRiskThreshold outside 10..100
            Assert.IsType<BadRequestObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                AlertRiskThreshold = 5.0
            }));
            Assert.IsType<BadRequestObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                AlertRiskThreshold = 101.0
            }));

            // Reject invalid defenseMode (including numeric enum bypass)
            Assert.IsType<BadRequestObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                DefenseMode = "AllowAll"
            }));
            Assert.IsType<BadRequestObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                DefenseMode = "99"
            }));

            // Valid update mutates live singletons and persists atomically
            var putOk = Assert.IsType<OkObjectResult>(controller1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                ApplicationName = "TUM-OpenSIEM-BankProd",
                Environment = "Production",
                AlertRiskThreshold = 82.5,
                EnableAutoPiiMasking = true,
                EnableThreatDetection = true,
                EnableMerkleChaining = true,
                WormRetentionDays = 365,
                NtpServerHost = "time.nist.gov",
                DefenseMode = "ActiveBlock",
                CorsOrigins = ExpectedCorsOrigins
            }));

            var updatedDto = Assert.IsType<SystemSettingsDto>(putOk.Value);
            Assert.Equal("TUM-OpenSIEM-BankProd", updatedDto.ApplicationName);
            Assert.Equal(82.5, updatedDto.AlertRiskThreshold);
            Assert.Equal(365, updatedDto.WormRetentionDays);
            Assert.Equal("time.nist.gov", updatedDto.NtpServerHost);
            Assert.Equal("ActiveBlock", updatedDto.DefenseMode);
            Assert.Single(updatedDto.CorsOrigins);
            Assert.Equal("https://soc.internal.example", updatedDto.CorsOrigins[0]);

            // Live singletons reflect changes immediately
            Assert.Equal(365, tumOptions1.WormRetentionDays);
            Assert.Equal(ThreatDefenseMode.ActiveBlock, tumOptions1.DefenseMode);
            Assert.Equal(82.5, siemOptions1.Value.AlertRiskThreshold);

            // Persisted file exists
            Assert.True(File.Exists(Path.Combine(dir, "system_settings.json")));

            // Simulate restart with fresh singleton option instances
            var tumOptions2 = new TumLogOptions { StorageDirectory = dir };
            var siemOptions2 = Options.Create(new SiemServerOptions { StorageDirectory = dir });
            var controller2 = new SettingsController(tumOptions2, siemOptions2);

            var getRestarted = Assert.IsType<OkObjectResult>(controller2.GetSystemSettings());
            var restartedDto = Assert.IsType<SystemSettingsDto>(getRestarted.Value);
            Assert.Equal("TUM-OpenSIEM-BankProd", restartedDto.ApplicationName);
            Assert.Equal(82.5, restartedDto.AlertRiskThreshold);
            Assert.Equal(365, restartedDto.WormRetentionDays);
            Assert.Equal("time.nist.gov", restartedDto.NtpServerHost);
            Assert.Equal("ActiveBlock", restartedDto.DefenseMode);
            Assert.Equal(ThreatDefenseMode.ActiveBlock, tumOptions2.DefenseMode);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 4. RBAC Granular Permission Policy Attribute Verification
    // =========================================================================

    [Fact]
    public void AdminControllers_Should_Enforce_Required_Authorize_And_Admin_Role_Attributes()
    {
        // UsersController: class-level [Authorize] + granular method-level CRUD/Group policies
        Assert.NotNull(typeof(UsersController).GetCustomAttribute<AuthorizeAttribute>());
        Assert.Contains(
            typeof(UsersController).GetMethod(nameof(UsersController.GetUsers))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.UsersRead);
        Assert.Contains(
            typeof(UsersController).GetMethod(nameof(UsersController.CreateUser))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.UsersManage);
        Assert.Contains(
            typeof(UsersController).GetMethod(nameof(UsersController.DeleteUser))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.UsersDelete);
        Assert.Contains(
            typeof(UsersController).GetMethod(nameof(UsersController.CreatePermissionGroup))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.GroupsManage);

        // AlertsController: granular Read / Manage / Delete policies
        Assert.NotNull(typeof(AlertsController).GetCustomAttribute<AuthorizeAttribute>());
        Assert.Contains(
            typeof(AlertsController).GetMethod(nameof(AlertsController.GetChannels))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.AlertsRead);
        Assert.Contains(
            typeof(AlertsController).GetMethod(nameof(AlertsController.CreateChannel))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.AlertsManage);
        Assert.Contains(
            typeof(AlertsController).GetMethod(nameof(AlertsController.UpdateChannel))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.AlertsManage);
        Assert.Contains(
            typeof(AlertsController).GetMethod(nameof(AlertsController.DeleteChannel))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.AlertsDelete);
        Assert.Contains(
            typeof(AlertsController).GetMethod(nameof(AlertsController.TestChannel))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.AlertsManage);

        // SettingsController: granular Read / Manage policies
        Assert.NotNull(typeof(SettingsController).GetCustomAttribute<AuthorizeAttribute>());
        Assert.Contains(
            typeof(SettingsController).GetMethod(nameof(SettingsController.GetSystemSettings))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.SettingsRead);
        Assert.Contains(
            typeof(SettingsController).GetMethod(nameof(SettingsController.UpdateSystemSettings))!
                .GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == SiemPermissions.SettingsManage);
    }

    private static readonly string[] ExpectedTenantTables = ["ot_telemetry_metrics_t_acme", "ot_telemetry_metrics_t_beta"];

    [Fact]
    public async Task SettingsController_AuditsRetentionShortening_AndValidatesMergedPolicyWithoutRetentionField()
    {
        string testDir = Path.Combine(Path.GetTempPath(), $"tum-settings-audit-{Guid.NewGuid():N}");
        Directory.CreateDirectory(testDir);
        try
        {
            var logOptions = new TumLogOptions { StorageDirectory = testDir, WormRetentionDays = 180 };
            var siemOptions = new SiemServerOptions { StorageDirectory = testDir, WormRetentionDays = 180, MaxWormRetentionDays = 3650 };
            var storage = new Tum.Trust.Security.Infrastructure.Logging.TamperProofLogChain(logOptions);
            var controller = new SettingsController(
                logOptions,
                Microsoft.Extensions.Options.Options.Create(siemOptions),
                NullLogger<SettingsController>.Instance,
                ledgerStorage: storage);

            // Omitting WormRetentionDays still validates current retention (180) against EnforcePolicyFloor / MaxWormRetentionDays
            Assert.IsType<BadRequestObjectResult>(controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                EnforcePolicyFloor = true,
                AdvisoryMinRetentionDays = 365
            }));
            Assert.IsType<BadRequestObjectResult>(controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                MaxWormRetentionDays = 90
            }));

            // Shortening without confirmation is rejected
            Assert.IsType<BadRequestObjectResult>(controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 30
            }));

            // Shortening with confirmation records ATTEMPT and SHORTENED audit entries
            var ok = Assert.IsType<OkObjectResult>(controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 30,
                AdvisoryMinRetentionDays = 90,
                EnforcePolicyFloor = false,
                RetentionPolicyName = "Lab-30d",
                ConfirmRetentionShortening = true
            }));
            var dto = Assert.IsType<SystemSettingsDto>(ok.Value);
            Assert.Equal(30, dto.WormRetentionDays);
            Assert.NotNull(dto.DiskUsagePercent);

            var entries = await storage.GetRecentEntriesAsync(10);
            Assert.Contains(entries, e => e.EventName == "WORM.RETENTION.SHORTENING_ATTEMPT");
            Assert.Contains(entries, e => e.EventName == "WORM.RETENTION.SHORTENED");

            // Recover pending shortening completion from persisted JSON
            string settingsPath = Path.Combine(testDir, "system_settings.json");
            var obj = System.Text.Json.Nodes.JsonNode.Parse(await File.ReadAllTextAsync(settingsPath))!.AsObject();
            obj["pendingShorteningPreviousRetention"] = 180;
            obj["pendingShorteningTargetRetention"] = 30;
            obj["pendingShorteningPolicyName"] = "Lab-Recover";
            await File.WriteAllTextAsync(settingsPath, obj.ToJsonString());

            var recoveredOk = Assert.IsType<OkObjectResult>(controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                RetentionPolicyName = "Lab-Recover"
            }));
            Assert.IsType<SystemSettingsDto>(recoveredOk.Value);

            var recoveredEntries = await storage.GetRecentEntriesAsync(20);
            Assert.Contains(recoveredEntries, e => e.PayloadSanitized.Contains("Recovered completion audit", StringComparison.Ordinal));

            // Boundary BadRequest checks on SettingsController
            Assert.IsType<BadRequestObjectResult>(controller.UpdateSystemSettings(new UpdateSystemSettingsRequest { AdvisoryMinRetentionDays = -1 }));
            Assert.IsType<BadRequestObjectResult>(controller.UpdateSystemSettings(new UpdateSystemSettingsRequest { MaxWormRetentionDays = 0 }));
            Assert.IsType<BadRequestObjectResult>(controller.UpdateSystemSettings(new UpdateSystemSettingsRequest { WormRetentionDays = 0 }));

            // ClickHouseStorageOptions validates OtTelemetryRetentionDays bounds
            var badCh = new ClickHouseStorageOptions { Endpoint = "https://ch.internal:8443", OtTelemetryRetentionDays = 40000 };
            Assert.Throws<InvalidOperationException>(() => badCh.Validate());

            // ClickHouseSinkAdapter.ListTablesAsync parses TabSeparatedRaw table names
            using var mockHttp = new System.Net.Http.HttpClient(new StubChHandler("ot_telemetry_metrics_t_acme\not_telemetry_metrics_t_beta\n"));
            var chAdapter = new Tum.Trust.Security.Infrastructure.Adapters.ClickHouse.ClickHouseSinkAdapter(
                new Tum.Trust.Security.Infrastructure.Adapters.ClickHouse.ClickHouseSinkOptions
                {
                    EndpointUri = "https://ch.internal:8443",
                    Database = "tum_logs",
                    TableName = "security_logs",
                    IsEnabled = true
                },
                mockHttp);
            var tables = await chAdapter.ListTablesAsync("tum_logs", "ot_telemetry_metrics_t_");
            Assert.Equal(ExpectedTenantTables, tables);
        }
        finally
        {
            if (Directory.Exists(testDir))
            {
                try { Directory.Delete(testDir, true); } catch { }
            }
        }
    }

    private sealed class StubChHandler(string body) : System.Net.Http.HttpMessageHandler
    {
        protected override Task<System.Net.Http.HttpResponseMessage> SendAsync(System.Net.Http.HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new System.Net.Http.StringContent(body)
            });
    }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Identity;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class OidcAbsoluteSessionTests
{
    private sealed class MutableTimeProvider(DateTimeOffset startUtc) : TimeProvider
    {
        public DateTimeOffset CurrentUtc { get; set; } = startUtc;
        public override DateTimeOffset GetUtcNow() => CurrentUtc;
    }

    [Fact]
    public void Refresh_Token_Fails_After_Absolute_Session_Cap_Even_If_Silent_Refresh_Repeated()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"tum-oidc-cap-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var time = new MutableTimeProvider(new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero));
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = tempDir,
                    ["Oidc:AccessTokenLifetimeSeconds"] = "900",
                    ["Oidc:RefreshTokenLifetimeSeconds"] = "1800",
                    ["Oidc:AbsoluteSessionLifetimeSeconds"] = "900"
                })
                .Build();

            var auth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                [
                    new AuthBootstrapUser
                    {
                        Username = "admin",
                        Password = "AdminOidcPassword!2026",
                        FullName = "SOC Lead Administrator",
                        Role = AdminUserRoles.Administrator,
                        Department = "Global SecOps"
                    }
                ],
                timeProvider: time,
                storageDirectory: null);

            var options = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            using var oidc = new OidcProviderService(auth, config, options, NullLogger<OidcProviderService>.Instance, time);

            var initial = oidc.IssueTokensForFederatedUser(new OidcUserIdentity
            {
                Username = "admin",
                FullName = "SOC Lead Administrator",
                Role = AdminUserRoles.Administrator,
                Department = "Global SecOps",
                ExternalProvider = "Keycloak",
                ExternalSubject = "sub-1"
            }, "https://siem.tum.local");
            Assert.NotNull(initial.RefreshToken);

            // Within 900s cap -> refresh succeeds
            time.CurrentUtc = time.CurrentUtc.AddSeconds(300);
            var rotated = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = initial.RefreshToken
            }, "https://siem.tum.local");
            Assert.True(rotated.Succeeded);
            Assert.NotNull(rotated.Value?.RefreshToken);

            // Advance past 900s absolute session lifetime from auth_time -> refresh MUST be rejected even though refresh TTL is 1800s.
            time.CurrentUtc = time.CurrentUtc.AddSeconds(610);
            var refreshRejected = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = rotated.Value!.RefreshToken
            }, "https://siem.tum.local");

            Assert.False(refreshRejected.Succeeded);
            Assert.Equal("invalid_grant", refreshRejected.Error);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }
}

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.OpenApi.Models;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.Serialization;

namespace Tum.Siem.Server.Extensions;

public static class ServiceCollectionExtensions
{
    public const string AuthRateLimitPolicyName = "auth-endpoint-limit";

    // ASP.NET Core's web defaults, which WriteAsJsonAsync used when given no options.
    private static readonly System.Text.Json.JsonSerializerOptions WebJsonOptions = new(System.Text.Json.JsonSerializerDefaults.Web);
    public const string StatusRateLimitPolicyName = "status-endpoint-limit";
    public const string AiRateLimitPolicyName = "ai-endpoint-limit";

    public static IServiceCollection AddSiemInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration,
        bool offlineDiagnostics = false)
    {
        // 1. Strongly typed options
        var siemSection = configuration.GetSection(SiemServerOptions.SectionName);
        services.Configure<SiemServerOptions>(siemSection);
        var siemOptions = siemSection.Get<SiemServerOptions>() ?? new SiemServerOptions();

        // Tenant of the current request (store-per-tenant routing reads it).
        services.AddHttpContextAccessor();
        bool tenancyEnabled = bool.TryParse(configuration["Siem:Tenancy:Enabled"], out bool tenancyFlag) && tenancyFlag;
        services.AddSingleton<Tum.Siem.Application.Ports.Identity.ITenantContext>(sp => new HttpTenantContext(sp.GetRequiredService<IHttpContextAccessor>(), tenancyEnabled));
        services.AddSingleton<Tum.Siem.Application.Ports.Operations.IHttpListenerInfoProvider, ServerHttpListenerInfoProvider>();

        // 2-4. Wire Clean Architecture Infrastructure Layer & TumLog Core
        services.AddSiemInfrastructureLayer(configuration, siemOptions, offlineDiagnostics);

        // 5. Authentication & Authorization (Bearer Token + Granular RBAC Permission Policies)
        services.AddAuthentication(BearerAuthenticationDefaults.AuthenticationScheme)
            .AddScheme<AuthenticationSchemeOptions, BearerTokenAuthenticationHandler>(
                BearerAuthenticationDefaults.AuthenticationScheme,
                _ => { });
        services.AddAuthorization(options =>
        {
            foreach (string permission in SiemPermissions.AllCodes)
            {
                options.AddPolicy(permission, policy =>
                {
                    policy.RequireAuthenticatedUser();
                    policy.RequireClaim(SiemPermissions.ClaimType, permission);
                });
            }
        });

        // 6. Controllers & Web API
        services.AddControllers()
            .AddJsonOptions(options =>
            {
                options.JsonSerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase;
            });

        // 7. Swagger / OpenAPI Documentation
        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(c =>
        {
            c.SwaggerDoc("v1", new OpenApiInfo
            {
                Title = "TUM-SOC Platform API (Phase 1: SIEM Core)",
                Version = "v2.0",
                Description = "Sovereign Enterprise SOC Platform - Phase 1: Real-time SIEM & Security Mesh with tamper-evident WORM ledger, PII redaction, and RBAC controls aligned with Thai CCA Sec 26, PDPA, and ISO/IEC 27001 technical workflows",
                Contact = new OpenApiContact
                {
                    Name = "TUM Trust Security Engineering",
                    Url = new Uri("https://tum.trustsecurity.io")
                }
            });

            c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
            {
                Description = "Enter JWT / Sovereign Bearer token (e.g. 'Bearer {token}')",
                Name = "Authorization",
                In = ParameterLocation.Header,
                Type = SecuritySchemeType.ApiKey,
                Scheme = "Bearer"
            });

            c.AddSecurityRequirement(new OpenApiSecurityRequirement
            {
                {
                    new OpenApiSecurityScheme
                    {
                        Reference = new OpenApiReference
                        {
                            Type = ReferenceType.SecurityScheme,
                            Id = "Bearer"
                        }
                    },
                    Array.Empty<string>()
                }
            });
        });

        // 8. CORS (explicit configurable origins only; never wildcard AllowAnyOrigin by default)
        string[] configuredOrigins = (siemOptions.CorsOrigins ?? Array.Empty<string>())
            .Where(o => !string.IsNullOrWhiteSpace(o) && !string.Equals(o.Trim(), "*", StringComparison.Ordinal))
            .Select(o => o.Trim().TrimEnd('/'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (configuredOrigins.Length == 0)
        {
            configuredOrigins = ["http://localhost:5173", "http://localhost:5200"];
        }

        services.AddCors(opts =>
        {
            opts.AddDefaultPolicy(p =>
            {
                p.WithOrigins(configuredOrigins)
                 .AllowAnyHeader()
                 .AllowAnyMethod()
                 .AllowCredentials();
            });
        });

        // 8.5 Rate Limiting for anonymous authentication & SSO endpoints (brute-force protection)
        int authPermitLimit = int.TryParse(configuration["Auth:RateLimitPerMinute"], out int configuredAuthLimit) && configuredAuthLimit > 0
            ? configuredAuthLimit
            : 60;

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = async (context, cancellationToken) =>
            {
                var problem = new ProblemDetails
                {
                    Title = "Too Many Requests",
                    Detail = "Rate limit exceeded. Please retry later.",
                    Status = StatusCodes.Status429TooManyRequests
                };
                await context.HttpContext.Response.WriteAsJsonAsync(
                    problem,
                    ServerAotJson.Info<ProblemDetails>(WebJsonOptions),
                    contentType: "application/problem+json",
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            };
            options.AddPolicy(AuthRateLimitPolicyName, httpContext =>
            {
                string partitionKey = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                return RateLimitPartition.GetFixedWindowLimiter(
                    partitionKey,
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = authPermitLimit,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0,
                        AutoReplenishment = true
                    });
            });

            // AI calls spend provider tokens: per caller (user, else client IP), Ai:RateLimitPerMinute (default 10).
            int aiPermitLimit = int.TryParse(configuration["Ai:RateLimitPerMinute"], out int configuredAiLimit) && configuredAiLimit > 0
                ? configuredAiLimit
                : 10;
            options.AddPolicy(AiRateLimitPolicyName, httpContext =>
            {
                string partitionKey = httpContext.User?.Identity?.IsAuthenticated == true && !string.IsNullOrEmpty(httpContext.User.Identity.Name)
                    ? "user:" + httpContext.User.Identity.Name
                    : "ip:" + (httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");
                return RateLimitPartition.GetFixedWindowLimiter(
                    partitionKey,
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = aiPermitLimit,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0,
                        AutoReplenishment = true
                    });
            });

            int statusPermitLimit = int.TryParse(configuration["Status:RateLimitPerMinute"], out int configuredStatusLimit) && configuredStatusLimit > 0
                ? configuredStatusLimit
                : 60;
            options.AddPolicy(StatusRateLimitPolicyName, httpContext =>
            {
                string partitionKey = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                return RateLimitPartition.GetFixedWindowLimiter(
                    partitionKey,
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = statusPermitLimit,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0,
                        AutoReplenishment = true
                    });
            });
        });

        // 9. Health Checks
        services.AddHealthChecks();

        return services;
    }
}

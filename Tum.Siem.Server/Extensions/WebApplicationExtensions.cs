// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Server.Middleware;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Siem.Application.Ports.Detection;

namespace Tum.Siem.Server.Extensions;

public static class WebApplicationExtensions
{
    /// <summary>Opt-in to serve Swagger outside Development (Admin session required). Env var: <c>Siem__Api__EnableSwagger</c>.</summary>
    public const string SwaggerOptInKey = "Siem:Api:EnableSwagger";

    private static void UseSwaggerDocs(WebApplication app)
    {
        app.UseSwagger();
        app.UseSwaggerUI(c =>
        {
            c.SwaggerEndpoint("/swagger/v1/swagger.json", "TUM-SOC Core v2.0 (SIEM Edition)");
            c.RoutePrefix = "swagger";
            c.DocumentTitle = "TUM-SOC Platform API Explorer (SIEM Core)";
        });
    }

    public static WebApplication UseSiemPipeline(this WebApplication app)
    {
        // 1. Global Exception Shielding & Security Headers
        app.UseMiddleware<GlobalExceptionMiddleware>();
        app.UseMiddleware<SecurityHeadersMiddleware>();
        app.UseMiddleware<DecoyRouteMiddleware>();   // before static files and routing: a decoy path must never resolve

        // 2. Swagger / OpenAPI: the full API surface (routes, DTO schemas, auth scheme). Development only, unless an
        //    operator opts in with Siem:Api:EnableSwagger=true; outside Development it then requires an Admin session.
        bool isDevelopment = app.Environment.IsDevelopment();
        bool swaggerEnabled = isDevelopment || app.Configuration.GetValue<bool>(SwaggerOptInKey);
        if (swaggerEnabled && isDevelopment)
        {
            UseSwaggerDocs(app);
        }

        // 3. Static Files for modern SPA frontend (React / Vite)
        app.UseDefaultFiles();
        app.UseStaticFiles();

        // 4. Routing, CORS, Rate Limiting, Authentication & Authorization
        app.UseRouting();
        app.UseCors();
        app.UseAuthentication();
        // After authentication so per-user policies (AI endpoints) see the caller; anonymous policies still key on IP.
        app.UseRateLimiter();
        if (swaggerEnabled && !isDevelopment)
        {
            // Swagger is middleware, not an endpoint, so [Authorize] can't protect it: gate the path explicitly. A plain
            // prefix (not StartsWithSegments): Swashbuckle's UI also answers /swaggerindex.html (optional slash).
            app.UseWhen(ctx => ctx.Request.Path.Value?.StartsWith("/swagger", StringComparison.OrdinalIgnoreCase) == true, branch => branch.Use(async (ctx, next) =>
            {
                if (ctx.User.Identity?.IsAuthenticated != true)
                {
                    ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    return;
                }

                if (!ctx.User.IsInRole("Admin"))
                {
                    ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return;
                }

                await next();
            }));
            UseSwaggerDocs(app);
        }
        app.UseMiddleware<WebAuditMiddleware>();
        app.UseAuthorization();

        // 5. Health Checks
        app.MapHealthChecks("/health");

        // 6. Controllers
        app.MapControllers();

        // 7. SPA Fallback routing
        app.MapFallback(async context =>
        {
            // If request is under /api (or /swagger while Swagger is disabled), do not fallback to index.html
            if (context.Request.Path.StartsWithSegments("/api") || context.Request.Path.StartsWithSegments("/swagger"))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            // Check if SPA index.html exists in wwwroot or visualizers fallback
            string wwwrootIndex = Path.Combine(app.Environment.WebRootPath ?? Path.Combine(AppContext.BaseDirectory, "wwwroot"), "index.html");
            if (File.Exists(wwwrootIndex))
            {
                context.Response.ContentType = "text/html; charset=utf-8";
                await context.Response.SendFileAsync(wwwrootIndex);
                return;
            }

            // Fallback to visualizers/index.html if available
            string? fallbackHtml = FindFallbackVisualizer();
            if (fallbackHtml != null && File.Exists(fallbackHtml))
            {
                context.Response.ContentType = "text/html; charset=utf-8";
                await context.Response.SendFileAsync(fallbackHtml);
                return;
            }

            context.Response.ContentType = "text/html; charset=utf-8";
            await context.Response.WriteAsync("<h1>TUM-OpenSIEM Core Online</h1><p>Web console bundle not found. Please build frontend or place static assets in wwwroot.</p>");
        });

        // 8. Restore persisted Sigma engine logsource routing config, then auto-load Sigma Detection Rules
        using (var scope = app.Services.CreateScope())
        {
            var sigmaConfigService = scope.ServiceProvider.GetRequiredService<ISigmaEngineConfigService>();
            sigmaConfigService.RestorePersistedConfig();

            var ruleLoader = scope.ServiceProvider.GetRequiredService<ISigmaRuleLoaderService>();
            ruleLoader.LoadAllRules();

            // 9. Restore correlation windows that were in progress before the restart, from the sealed ledger files
            //    (not the bounded recent-entry cache, which may hold fewer events than a correlation window).
            var storage = scope.ServiceProvider.GetRequiredService<ITamperProofLogStorage>();
            var sigma = scope.ServiceProvider.GetRequiredService<ISigmaRuleEngine>();
            sigma.WarmUpCorrelations(storage.ReadSealedEntries(), DateTimeOffset.UtcNow);
        }

        return app;
    }

    private static string? FindFallbackVisualizer()
    {
        string current = AppContext.BaseDirectory;
        for (int i = 0; i < 5; i++)
        {
            string candidate = Path.Combine(current, "visualizers", "index.html");
            if (File.Exists(candidate)) return candidate;

            var parent = Directory.GetParent(current);
            if (parent == null) break;
            current = parent.FullName;
        }

        return null;
    }
}

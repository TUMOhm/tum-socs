// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Authentication;
using Tum.Siem.Server.Cli;
using Tum.Siem.Server.Extensions;

// Offline maintenance & self-diagnostics commands run instead of the web host.
if (args.Length > 0 && args[0] == LedgerCommand.Name)
{
    return await LedgerCommand.RunAsync(args[1..], Console.Out, Console.Error);
}

if (DiagnoseCommand.IsInvocation(args))
{
    return await DiagnoseCommand.RunAsync(args[1..], Console.Out, Console.Error);
}

var builder = WebApplication.CreateBuilder(args);

// Enforce TLS 1.2 / TLS 1.3 minimum protocol on Kestrel HTTPS listeners
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.ConfigureHttpsDefaults(https =>
    {
        https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
    });
});

// Fail-closed TLS enforcement when TUM_REQUIRE_TLS=true (matches mandatory SSL/TLS deployment standard)
bool requireTls = string.Equals(
    builder.Configuration["TUM_REQUIRE_TLS"] ?? Environment.GetEnvironmentVariable("TUM_REQUIRE_TLS"),
    "true",
    StringComparison.OrdinalIgnoreCase);

if (requireTls)
{
    TlsBoundary.Validate(
        TlsBoundary.ListeningUrls(builder.Configuration),
        builder.Configuration["Kestrel:Certificates:Default:Path"],
        builder.Configuration["Kestrel:Certificates:Default:KeyPath"]);
}

// Register Enterprise OpenSIEM Services & Infrastructure
builder.Services.AddSiemInfrastructure(builder.Configuration);

var app = builder.Build();

// Configure HTTP Middleware Pipeline & Endpoint Routing
app.UseSiemPipeline();

await app.RunAsync();
return 0;

public partial class Program { }

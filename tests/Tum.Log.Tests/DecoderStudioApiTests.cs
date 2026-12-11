// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// HTTP coverage of the Decoder Studio API: admin-only RBAC, WORM audit on every mutation, fail-closed storage,
/// request caps, id handling, and proof that the pasted sample is never persisted (reuses the routing test host).
/// </summary>
public sealed partial class SigmaLogsourceRoutingTests
{
    private const string StudioBase = "/api/decoders/studio";
    private const string StudioMarker = "ZXQ-HTTP-SAMPLE-MARKER-5c2e";

    private static readonly string[] StudioExpectedEvents =
    [
        DecoderStudioService.AuditEventCreated,
        DecoderStudioService.AuditEventUpdated,
        DecoderStudioService.AuditEventOverridden,
        DecoderStudioService.AuditEventDeleted,
        DecoderStudioService.AuditEventImported,
        DecoderStudioService.AuditEventDeleted
    ];

    private static DecoderStudioDraft StudioDraft(string id = "studio-http-kv") => new()
    {
        Id = id,
        Version = "1.0.0",
        Vendor = "Acme",
        LogSource = new DecoderStudioLogSourceDraft { Product = "studiotest", Service = "edgefw", Category = "firewall" },
        Match = new DecoderStudioMatchDraft { Literals = ["ACME"] },
        Parse = new DecoderStudioParseDraft { Primitive = "kv" },
        Mappings = new DecoderStudioMappingsDraft
        {
            Normalized = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["client_ip"] = ["src"] }
        }
    };

    private static string StudioHashTree(string root)
    {
        var sb = new StringBuilder();
        foreach (string file in Directory.GetFiles(root, "*", SearchOption.AllDirectories).OrderBy(f => f, StringComparer.Ordinal))
        {
            sb.Append(Path.GetRelativePath(root, file)).Append(':').Append(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)))).Append('\n');
        }

        return sb.ToString();
    }

    [Fact]
    public async Task StudioApi_RequiresAdminSettingsManagePermissionOnEveryEndpoint()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "decoder_studio_rbac_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var host = await TestHost.StartAsync(tempDir, new InMemoryControlPlaneStoreStub(), tenancyEnabled: false);
            await host.CreateUserAsync("soc.analyst", AdminUserRoles.SocAnalyst, tenantId: null);
            await host.CreateUserAsync("decoder.reader", AdminUserRoles.SocAnalyst, tenantId: null, permissions: [SiemPermissions.DecodersRead]);
            await host.CreateUserAsync("settings.admin", AdminUserRoles.SocAnalyst, tenantId: null, permissions: [SiemPermissions.SettingsManage]);
            using var analyst = await host.LoginAsync("soc.analyst", "TestPass!2026");
            using var reader = await host.LoginAsync("decoder.reader", "TestPass!2026");
            using var delegated = await host.LoginAsync("settings.admin", "TestPass!2026");

            var save = new DecoderStudioSaveRequest { Draft = StudioDraft() };
            var analyze = new DecoderStudioAnalyzeRequest { Sample = "a=1 b=2" };
            var preview = new DecoderStudioPreviewRequest { Draft = StudioDraft(), Sample = "ACME src=1.1.1.1" };

            async Task<List<HttpStatusCode>> AllCalls(HttpClient c) =>
            [
                await Status(c.PostAsJsonAsync($"{StudioBase}/analyze", analyze)),
                await Status(c.PostAsJsonAsync($"{StudioBase}/preview", preview)),
                await Status(c.GetAsync($"{StudioBase}/packs")),
                await Status(c.GetAsync($"{StudioBase}/packs/fortigate-syslog")),
                await Status(c.GetAsync($"{StudioBase}/packs/fortigate-syslog/export")),
                await Status(c.PostAsJsonAsync($"{StudioBase}/packs", save)),
                await Status(c.PutAsJsonAsync($"{StudioBase}/packs/studio-http-kv", save)),
                await Status(c.PostAsync($"{StudioBase}/packs/fortigate-syslog/override", null)),
                await Status(c.PostAsJsonAsync($"{StudioBase}/import", save)),
                await Status(c.DeleteAsync($"{StudioBase}/packs/studio-http-kv"))
            ];

            foreach (HttpClient denied in new[] { host.Anonymous, analyst, reader })
            {
                HttpStatusCode expected = ReferenceEquals(denied, host.Anonymous) ? HttpStatusCode.Unauthorized : HttpStatusCode.Forbidden;
                List<HttpStatusCode> statuses = await AllCalls(denied);
                Assert.Equal(10, statuses.Count);
                Assert.All(statuses, status => Assert.Equal(expected, status));
            }

            // Nothing was stored or audited by any denied call.
            Assert.Empty(host.Services.GetRequiredService<ITamperProofLogStorage>().ReadSealedEntries()
                .Where(e => e.EventName?.StartsWith("DECODER.STUDIO.", StringComparison.Ordinal) == true));
            Assert.False(Directory.Exists(Path.Combine(tempDir, DecoderPacksOptions.DefaultUserDirectoryName)) &&
                         Directory.GetFiles(Path.Combine(tempDir, DecoderPacksOptions.DefaultUserDirectoryName)).Length > 0);

            // The same permission the settings screens use is what grants access; it can be delegated.
            Assert.Equal(HttpStatusCode.OK, (await delegated.GetAsync($"{StudioBase}/packs")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await host.Admin.PostAsJsonAsync($"{StudioBase}/analyze", analyze)).StatusCode);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }

        static async Task<HttpStatusCode> Status(Task<HttpResponseMessage> call)
        {
            using HttpResponseMessage response = await call;
            return response.StatusCode;
        }
    }

    [Fact]
    public async Task StudioApi_AuditsEveryMutation_KeepsBuiltInsUntouched_AndNeverStoresTheSample()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "decoder_studio_api_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string builtInRoot = Path.Combine(AppContext.BaseDirectory, DecoderPacksOptions.DefaultDirectory);
        string builtInBefore = StudioHashTree(builtInRoot);
        string sample = $"ACME action=allow src=10.0.0.5 dst=10.0.0.9 note={StudioMarker}";
        var store = new InMemoryControlPlaneStoreStub();
        try
        {
            using (var host = await TestHost.StartAsync(tempDir, store, tenancyEnabled: false))
            {
                var analysis = await (await host.Admin.PostAsJsonAsync($"{StudioBase}/analyze", new DecoderStudioAnalyzeRequest { Sample = sample }))
                    .Content.ReadFromJsonAsync<DecoderStudioAnalyzeResponse>();
                Assert.Equal("kv", analysis!.RecommendedPrimitive);
                Assert.False(analysis.Persisted);

                var preview = await (await host.Admin.PostAsJsonAsync($"{StudioBase}/preview",
                    new DecoderStudioPreviewRequest { Draft = StudioDraft(), Sample = sample })).Content.ReadFromJsonAsync<DecoderStudioPreviewResponse>();
                Assert.True(preview!.Valid);
                Assert.True(preview.Result!.SampleDecoded);
                Assert.Equal("10.0.0.5", preview.Result.ClientIp);
                Assert.False(preview.Persisted);
                Assert.NotNull(preview.Bucket);

                // 1. create
                var created = await host.Admin.PostAsJsonAsync($"{StudioBase}/packs", new DecoderStudioSaveRequest { Draft = StudioDraft() });
                Assert.Equal(HttpStatusCode.OK, created.StatusCode);

                var inventory = await host.Admin.GetFromJsonAsync<DecoderStudioInventory>($"{StudioBase}/packs");
                Assert.True(inventory!.Enabled);
                Assert.Equal("user", inventory.Packs.Single(p => p.Id == "studio-http-kv").Origin);
                Assert.Equal("builtin", inventory.Packs.Single(p => p.Id == "fortigate-syslog").Origin);

                var detail = await host.Admin.GetFromJsonAsync<DecoderStudioPackDetail>($"{StudioBase}/packs/studio-http-kv");
                Assert.Equal("kv", detail!.Draft!.Parse.Primitive);
                var export = await host.Admin.GetAsync($"{StudioBase}/packs/studio-http-kv/export");
                Assert.Equal(HttpStatusCode.OK, export.StatusCode);
                Assert.Contains("yaml", export.Content.Headers.ContentType!.MediaType);
                Assert.Contains("id: 'studio-http-kv'", await export.Content.ReadAsStringAsync());

                // 2. replace
                DecoderStudioDraft v2 = StudioDraft();
                v2.Version = "2.0.0";
                Assert.Equal(HttpStatusCode.OK, (await host.Admin.PutAsJsonAsync($"{StudioBase}/packs/studio-http-kv", new DecoderStudioSaveRequest { Draft = v2 })).StatusCode);

                // 3. override a built-in (verbatim copy), 4. delete the override
                var overridden = await host.Admin.PostAsync($"{StudioBase}/packs/fortigate-syslog/override", null);
                Assert.Equal(HttpStatusCode.OK, overridden.StatusCode);
                Assert.Equal("override", (await overridden.Content.ReadFromJsonAsync<DecoderStudioMutationResult>())!.Pack!.Origin);
                Assert.Equal(HttpStatusCode.OK, (await host.Admin.DeleteAsync($"{StudioBase}/packs/fortigate-syslog")).StatusCode);

                // 5. import, 6. delete
                string importYaml = DecoderPackYamlText("imported-http");
                Assert.Equal(HttpStatusCode.OK, (await host.Admin.PostAsJsonAsync($"{StudioBase}/import", new DecoderStudioSaveRequest { PackText = importYaml })).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await host.Admin.DeleteAsync($"{StudioBase}/packs/imported-http")).StatusCode);

                // Remaining local pack for the restart check.
                var ledger = host.Services.GetRequiredService<ITamperProofLogStorage>();
                var studioEvents = ledger.ReadSealedEntries().Where(e => e.EventName?.StartsWith("DECODER.STUDIO.", StringComparison.Ordinal) == true).ToList();
                Assert.Equal(
                    new[] { StudioExpectedEvents[0], StudioExpectedEvents[1], StudioExpectedEvents[2], StudioExpectedEvents[3], StudioExpectedEvents[4], StudioExpectedEvents[5] },
                    studioEvents.Select(e => e.EventName).ToArray());
                Assert.All(studioEvents, e => Assert.False(string.IsNullOrWhiteSpace(e.UserId)));

                // The sample is nowhere: not in the ledger, not in any file under the node's storage directory.
                Assert.DoesNotContain(ledger.ReadSealedEntries(), e => e.PayloadSanitized?.Contains(StudioMarker, StringComparison.Ordinal) == true);
            }

            foreach (string file in Directory.GetFiles(tempDir, "*", SearchOption.AllDirectories))
            {
                try
                {
                    using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    using var reader = new StreamReader(fs, Encoding.UTF8);
                    Assert.DoesNotContain(StudioMarker, await reader.ReadToEndAsync());
                }
                catch (IOException)
                {
                    // Locked runtime files cannot hold the sample; the explicit ledger and user-pack checks cover them.
                }
            }

            Assert.Equal(builtInBefore, StudioHashTree(builtInRoot));

            // Restart: the remaining user pack is restored from the local directory.
            using var restarted = await TestHost.StartAsync(tempDir, store, tenancyEnabled: false);
            var restored = await restarted.Admin.GetFromJsonAsync<DecoderStudioInventory>($"{StudioBase}/packs");
            DecoderStudioPackEntry pack = restored!.Packs.Single(p => p.Id == "studio-http-kv");
            Assert.Equal(("user", "2.0.0"), (pack.Origin, pack.Version));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task StudioApi_FailsClosedWith503WhenTheAuditLedgerIsUnavailable()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "decoder_studio_failclosed_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var store = new InMemoryControlPlaneStoreStub();
        try
        {
            using (var host = await TestHost.StartAsync(tempDir, store, tenancyEnabled: false))
            {
                Assert.Equal(HttpStatusCode.OK, (await host.Admin.PostAsJsonAsync($"{StudioBase}/packs", new DecoderStudioSaveRequest { Draft = StudioDraft() })).StatusCode);
            }

            using var failing = await TestHost.StartAsync(
                tempDir,
                store,
                tenancyEnabled: false,
                configureServices: services => services.Replace(ServiceDescriptor.Singleton<ITamperProofLogStorage>(new FailingLedgerStub())));

            string userDir = Path.Combine(tempDir, DecoderPacksOptions.DefaultUserDirectoryName);
            string packPath = Path.Combine(userDir, "studio-http-kv.yml");
            byte[] before = File.ReadAllBytes(packPath);

            DecoderStudioDraft changed = StudioDraft();
            changed.Version = "9.9.9";
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await failing.Admin.PostAsJsonAsync($"{StudioBase}/packs", new DecoderStudioSaveRequest { Draft = StudioDraft("studio-http-new") })).StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await failing.Admin.PutAsJsonAsync($"{StudioBase}/packs/studio-http-kv", new DecoderStudioSaveRequest { Draft = changed })).StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await failing.Admin.PostAsync($"{StudioBase}/packs/fortigate-syslog/override", null)).StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await failing.Admin.PostAsJsonAsync($"{StudioBase}/import", new DecoderStudioSaveRequest { PackText = DecoderPackYamlText("imported-fail") })).StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await failing.Admin.DeleteAsync($"{StudioBase}/packs/studio-http-kv")).StatusCode);

            Assert.Equal(before, File.ReadAllBytes(packPath));
            Assert.Equal(new[] { "studio-http-kv.yml" }, Directory.GetFiles(userDir).Select(Path.GetFileName).ToArray());
            var inventory = await failing.Admin.GetFromJsonAsync<DecoderStudioInventory>($"{StudioBase}/packs");
            Assert.Equal("1.0.0", inventory!.Packs.Single(p => p.Id == "studio-http-kv").Version);
            Assert.Equal("builtin", inventory.Packs.Single(p => p.Id == "fortigate-syslog").Origin);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task StudioApi_EnforcesCapsIdRulesConflictsAndRejectsUnsafeImports()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "decoder_studio_caps_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var host = await TestHost.StartAsync(tempDir, new InMemoryControlPlaneStoreStub(), tenancyEnabled: false);
            HttpClient admin = host.Admin;

            // Request body and sample caps.
            Assert.False((await admin.PostAsJsonAsync($"{StudioBase}/analyze",
                new DecoderStudioAnalyzeRequest { Sample = new string('a', (int)DecoderStudioController.MaxStudioRequestBytes + 1) })).IsSuccessStatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync($"{StudioBase}/analyze",
                new DecoderStudioAnalyzeRequest { Sample = "a=" + new string('x', Tum.Log.Infrastructure.Decoders.LogDecoderPipeline.MaxRawLogLength) })).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await admin.PostAsJsonAsync($"{StudioBase}/analyze",
                new DecoderStudioAnalyzeRequest { Sample = "a=" + new string('x', Tum.Log.Infrastructure.Decoders.LogDecoderPipeline.MaxRawLogLength - 2) })).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync($"{StudioBase}/analyze", new DecoderStudioAnalyzeRequest { Sample = "a=1\nb=2" })).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync($"{StudioBase}/analyze", new DecoderStudioAnalyzeRequest { Sample = "  " })).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsync($"{StudioBase}/analyze", new StringContent("null", Encoding.UTF8, "application/json"))).StatusCode);

            // Invalid drafts and imports are 400 with machine-readable codes, and nothing is stored or audited.
            var bothInputs = await admin.PostAsJsonAsync($"{StudioBase}/packs", new DecoderStudioSaveRequest { Draft = StudioDraft(), PackText = "id: x" });
            Assert.Equal(HttpStatusCode.BadRequest, bothInputs.StatusCode);
            Assert.Equal("INVALID_REQUEST", (await bothInputs.Content.ReadFromJsonAsync<DecoderStudioMutationResult>())!.Errors[0].Code);

            async Task<DecoderStudioMutationResult> RejectedImport(string text)
            {
                var response = await admin.PostAsJsonAsync($"{StudioBase}/import", new DecoderStudioSaveRequest { PackText = text });
                Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
                return (await response.Content.ReadFromJsonAsync<DecoderStudioMutationResult>())!;
            }

            string regexPack(string pattern) => DecoderPackYamlText("imp-regex", "regex", $"pattern: '{pattern}'");
            Assert.Contains((await RejectedImport(regexPack("(?<a>x)\\k<a>"))).Errors, e => e.Code == "UNSAFE_REGEX");
            Assert.Contains((await RejectedImport(regexPack("(?<a>x)(?=y)"))).Errors, e => e.Code == "UNSAFE_REGEX");
            Assert.Contains((await RejectedImport(DecoderPackYamlText("imp-big") + "\n# " + new string('x', 70 * 1024))).Errors, e => e.Code == "FILE_TOO_LARGE");
            Assert.Contains((await RejectedImport("id: x\nlogsource:\n\tproduct: p")).Errors, e => e.Code == "INVALID_YAML");
            Assert.NotEmpty((await RejectedImport("{ not json")).Errors);
            Assert.Contains((await RejectedImport(DecoderPackYamlText("con"))).Errors, e => e.Code == "INVALID_ID");

            // Ids: conflicts, built-ins, unknown, length, traversal-looking ids.
            Assert.Equal(HttpStatusCode.OK, (await admin.PostAsJsonAsync($"{StudioBase}/packs", new DecoderStudioSaveRequest { Draft = StudioDraft() })).StatusCode);
            Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync($"{StudioBase}/packs", new DecoderStudioSaveRequest { Draft = StudioDraft() })).StatusCode);
            Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync($"{StudioBase}/packs", new DecoderStudioSaveRequest { Draft = StudioDraft("fortigate-syslog") })).StatusCode);
            Assert.Equal(HttpStatusCode.Conflict, (await admin.DeleteAsync($"{StudioBase}/packs/cisco-asa-deny")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync($"{StudioBase}/packs/studio-http-kv/override", null)).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"{StudioBase}/packs/does-not-exist")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"{StudioBase}/packs/does-not-exist")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await admin.PutAsJsonAsync($"{StudioBase}/packs/does-not-exist", new DecoderStudioSaveRequest { Draft = StudioDraft("does-not-exist") })).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync($"{StudioBase}/packs/studio-http-kv", new DecoderStudioSaveRequest { Draft = StudioDraft("other") })).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.GetAsync($"{StudioBase}/packs/{new string('a', 65)}")).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.DeleteAsync($"{StudioBase}/packs/{new string('a', 65)}")).StatusCode);
            foreach (string hostile in new[] { "..%2F..%2Fappsettings", "..%5C..%5Cwindows", "%2e%2e", "a%2Fb" })
            {
                HttpStatusCode status = (await admin.DeleteAsync($"{StudioBase}/packs/{hostile}")).StatusCode;
                Assert.True(status is HttpStatusCode.BadRequest or HttpStatusCode.NotFound, $"{hostile} -> {(int)status}");
                status = (await admin.GetAsync($"{StudioBase}/packs/{hostile}/export")).StatusCode;
                Assert.True(status is HttpStatusCode.BadRequest or HttpStatusCode.NotFound, $"{hostile} export -> {(int)status}");
            }

            // Only the one valid user pack exists on disk; nothing escaped the user directory.
            string userDir = Path.Combine(tempDir, DecoderPacksOptions.DefaultUserDirectoryName);
            Assert.Equal(new[] { "studio-http-kv.yml" }, Directory.GetFiles(userDir).Select(Path.GetFileName).ToArray());
            Assert.Single(host.Services.GetRequiredService<ITamperProofLogStorage>().ReadSealedEntries()
                .Where(e => e.EventName?.StartsWith("DECODER.STUDIO.", StringComparison.Ordinal) == true));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task StudioApi_IsPlatformTenantOnlyBecausePacksAreSharedAcrossTenants()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "decoder_studio_tenant_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var host = await TestHost.StartAsync(tempDir, new InMemoryControlPlaneStoreStub(), tenancyEnabled: true);
            await host.CreateUserAsync("acme.admin", AdminUserRoles.Administrator, tenantId: "acme");
            using var tenantAdmin = await host.LoginAsync("acme.admin", "TestPass!2026");

            Assert.Equal(HttpStatusCode.Forbidden, (await tenantAdmin.GetAsync($"{StudioBase}/packs")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await tenantAdmin.PostAsJsonAsync($"{StudioBase}/analyze", new DecoderStudioAnalyzeRequest { Sample = "a=1 b=2" })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await tenantAdmin.PostAsJsonAsync($"{StudioBase}/packs", new DecoderStudioSaveRequest { Draft = StudioDraft() })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await tenantAdmin.PostAsync($"{StudioBase}/packs/fortigate-syslog/override", null)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await tenantAdmin.DeleteAsync($"{StudioBase}/packs/studio-http-kv")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await host.Admin.GetAsync($"{StudioBase}/packs")).StatusCode);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    private static string DecoderPackYamlText(string id, string primitive = "kv", string? extraParse = null)
    {
        string parse = extraParse is null ? $"  primitive: {primitive}" : $"  primitive: {primitive}\n  {extraParse}";
        return $"id: {id}\nversion: \"1\"\nvendor: Acme\nlogsource:\n  product: studiotest\n  service: edgefw\nmatch:\n  literals:\n    - \"ACME\"\nparse:\n{parse}\nmappings:\n  client_ip: src\n";
    }
}

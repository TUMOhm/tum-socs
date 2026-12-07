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
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Ledger checkpoints are signed by the custody key, verify offline, and break when edited.</summary>
public sealed class LedgerCheckpointTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "checkpoint_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _client;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_checkpoint",
            ["Auth:SigningKey"] = "checkpoint-test-signing-key-32-bytes-minimum!!!!!",
            ["Auth:AdminPassword"] = "CheckpointAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(LedgerCheckpointController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await (await _client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "CheckpointAdmin!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
    }

    public async Task DisposeAsync()
    {
        _client?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    [Fact]
    public async Task A_Checkpoint_Signs_The_Ledger_Head_And_Verifies_Offline_And_Online()
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        await storage.AppendEntryAsync(new TumLogEntry { EventName = "AUTH.LOGIN", PayloadSanitized = "ok" });
        var receipt = await storage.AppendEntryAsync(new TumLogEntry { EventName = "AUTH.LOGOUT", PayloadSanitized = "ok" });

        var response = await _client!.PostAsync("/api/audit/ledger-checkpoint", null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var checkpoint = (await response.Content.ReadFromJsonAsync<SignedLedgerCheckpoint>())!;

        Assert.True(checkpoint.ChainIntact);
        Assert.Equal(receipt.EntryHashSha256, checkpoint.LatestEntryHash);
        Assert.Equal("software-file", checkpoint.KeyBackend);

        // Offline: anyone with the public key can check it, no server needed.
        using var publicKey = ECDsa.Create();
        publicKey.ImportSubjectPublicKeyInfo(Convert.FromBase64String(checkpoint.PublicKeySpkiBase64), out _);
        Assert.True(publicKey.VerifyData(Encoding.UTF8.GetBytes(checkpoint.CanonicalPayload()), Convert.FromBase64String(checkpoint.SignatureBase64), HashAlgorithmName.SHA256));

        Assert.True(await Verify(checkpoint));
        Assert.False(await Verify(checkpoint with { TotalEntryCount = checkpoint.TotalEntryCount + 1 }));   // an edited count no longer verifies
        Assert.False(await Verify(checkpoint with { LatestEntryHash = new string('0', 64) }));
        Assert.False(await Verify(checkpoint with { KeyBackend = "hsm-pkcs11" }));                     // the custody claim is signed
    }

    private async Task<bool> Verify(SignedLedgerCheckpoint checkpoint)
    {
        var body = await (await _client!.PostAsJsonAsync("/api/audit/ledger-checkpoint/verify", checkpoint)).Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("valid").GetBoolean();
    }

    [Fact]
    public void The_Software_Key_Survives_A_Restart()
    {
        string path = Path.Combine(_dir, "custody", "k.p8");
        string first;
        using (var custody = new SoftwareKeyCustody(path))
        {
            first = custody.KeyId;
        }

        using var reopened = new SoftwareKeyCustody(path);
        Assert.Equal(first, reopened.KeyId);
        Assert.True(reopened.Verify(Encoding.UTF8.GetBytes("x"), reopened.Sign(Encoding.UTF8.GetBytes("x"))));
    }

    [Fact]
    public void A_Fresh_Key_Is_Published_Whole_With_No_Temp_Files_Left()
    {
        string dir = Path.Combine(_dir, "fresh");
        using (new SoftwareKeyCustody(Path.Combine(dir, "k.p8")))
        {
        }

        Assert.Equal(["k.p8"], Directory.GetFiles(dir).Select(f => Path.GetFileName(f)!).ToArray());
        Assert.True(new FileInfo(Path.Combine(dir, "k.p8")).Length > 0);
        if (!OperatingSystem.IsWindows())   // CI runs Linux: owner-only key and directory (the directory fsync ran too)
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(dir, "k.p8")));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(dir));
        }
    }

    [Fact]
    public void A_Non_P256_Key_File_Is_Rejected()
    {
        string path = Path.Combine(_dir, "p384.p8");
        using (var other = ECDsa.Create(ECCurve.NamedCurves.nistP384))
        {
            File.WriteAllBytes(path, other.ExportPkcs8PrivateKey());
        }

        Assert.Throws<CryptographicException>(() => new SoftwareKeyCustody(path));
    }
}

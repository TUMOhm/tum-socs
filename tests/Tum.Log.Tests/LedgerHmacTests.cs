// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Keyed (HMAC-SHA256, v3) ledger hashing. Someone who can rewrite the ledger files but lacks the key can
/// no longer forge a verifying chain; v1/v2 history keeps verifying; downgrades and missing keys fail closed.
/// </summary>
public sealed class LedgerHmacTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ledger_hmac_" + Guid.NewGuid().ToString("N"));
    private static readonly byte[] Key = RandomNumberGenerator.GetBytes(32);
    private static readonly int[] ExpectedHashVersions = [2, 2, 3];

    public LedgerHmacTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private TamperProofLogChain Chain(byte[]? key) => new(new TumLogOptions { StorageDirectory = _dir, LedgerHmacKey = key });

    private static TumLogEntry Entry(string id) => new() { LogId = id, EventName = "AUTH.FAILED", ClientIp = "203.0.113.9", PayloadSanitized = "login failed" };

    private string LedgerFile => Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();

    private TumLogEntry[] ReadEntries()
        => File.ReadAllLines(LedgerFile).Where(l => l.Length > 0)
            .Select(l => JsonSerializer.Deserialize(l, TumLogJsonSerializerContext.Default.TumLogEntry)!).ToArray();

    private void WriteEntries(TumLogEntry[] entries)
        => File.WriteAllLines(LedgerFile, entries.Select(e => JsonSerializer.Serialize(e, TumLogJsonSerializerContext.Default.TumLogEntry)));

    // The attacker knows the (open-source) algorithm, just not the key: recompute plain SHA-256 v2 hashes.
    private static string PlainV2Hash(TumLogEntry entry)
    {
        var payloadMethod = typeof(TamperProofLogChain).GetMethod("TryHashPayloadV2", BindingFlags.NonPublic | BindingFlags.Static)!;
        string payload = (string)payloadMethod.Invoke(null, new object[] { entry })!;
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
    }

    private static string MerkleNode(string left, string right)
        => (string)typeof(TamperProofLogChain).GetMethod("ComputeMerkleNode", BindingFlags.NonPublic | BindingFlags.Static)!
            .Invoke(null, new object[] { left, right })!;

    /// <summary>Tampers with the last entry and re-seals it with a plain SHA-256 hash and a matching Merkle root.</summary>
    private void TamperLastEntryAndResealWithoutKey(int sealAsVersion)
    {
        var entries = ReadEntries();
        var last = entries[^1];
        string prevMerkle = entries.Length > 1 ? entries[^2].MerkleRoot : new string('0', 64);
        last.ClientIp = "198.51.100.1";          // the cover-up
        last.HashVersion = sealAsVersion;
        last.TamperProofHash = PlainV2Hash(last);
        last.MerkleRoot = MerkleNode(prevMerkle, last.TamperProofHash);
        WriteEntries(entries);
    }

    [Fact]
    public async Task Keyed_Entries_Are_Sealed_As_V3_And_Verify_Across_Restarts()
    {
        var chain = Chain(Key);
        await chain.AppendEntryAsync(Entry("e1"));
        await chain.AppendEntryAsync(Entry("e2"));

        Assert.All(ReadEntries(), e => Assert.Equal(TamperProofLogChain.KeyedHashVersion, e.HashVersion));
        Assert.True(await chain.VerifyChainIntegrityAsync());
        Assert.True(await Chain(Key).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Unkeyed_V2_Chain_Can_Be_Forged_By_Recomputing_Hashes()
    {
        // Baseline that motivates keyed hashing: with write access, a plain SHA-256 chain is re-sealable.
        var chain = Chain(null);
        await chain.AppendEntryAsync(Entry("e1"));
        await chain.AppendEntryAsync(Entry("e2"));

        TamperLastEntryAndResealWithoutKey(sealAsVersion: TamperProofLogChain.CurrentHashVersion);

        Assert.True(await Chain(null).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Keyed_Chain_Detects_A_Rewrite_Resealed_Without_The_Key()
    {
        var chain = Chain(Key);
        await chain.AppendEntryAsync(Entry("e1"));
        await chain.AppendEntryAsync(Entry("e2"));

        TamperLastEntryAndResealWithoutKey(sealAsVersion: TamperProofLogChain.KeyedHashVersion);

        Assert.False(await Chain(Key).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Downgrading_A_Keyed_Tail_To_Unkeyed_V2_Fails()
    {
        var chain = Chain(Key);
        await chain.AppendEntryAsync(Entry("e1"));
        await chain.AppendEntryAsync(Entry("e2"));

        // A perfectly consistent plain-SHA-256 v2 re-seal of the last entry: only the downgrade rule catches it.
        TamperLastEntryAndResealWithoutKey(sealAsVersion: TamperProofLogChain.CurrentHashVersion);

        Assert.False(await Chain(Key).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Existing_V2_History_Keeps_Verifying_After_Enabling_The_Key()
    {
        var before = Chain(null);
        await before.AppendEntryAsync(Entry("old1"));
        await before.AppendEntryAsync(Entry("old2"));

        var after = Chain(Key);
        await after.AppendEntryAsync(Entry("new1"));

        Assert.Equal(ExpectedHashVersions, ReadEntries().Select(e => e.HashVersion));
        Assert.True(await after.VerifyChainIntegrityAsync());
        Assert.True(await Chain(Key).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Keyed_Ledger_Fails_Closed_Without_The_Key_Or_With_Another_Key()
    {
        var chain = Chain(Key);
        await chain.AppendEntryAsync(Entry("e1"));

        Assert.False(await Chain(null).VerifyChainIntegrityAsync());
        Assert.False(await Chain(RandomNumberGenerator.GetBytes(32)).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Appending_Over_A_Keyed_Tail_Without_The_Same_Key_Is_Refused_Before_Anything_Is_Written()
    {
        await Chain(Key).AppendEntryAsync(Entry("e1"));
        int lines = File.ReadAllLines(LedgerFile).Length;

        await Assert.ThrowsAsync<InvalidOperationException>(() => Chain(null).AppendEntryAsync(Entry("unkeyed")));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Chain(RandomNumberGenerator.GetBytes(32)).AppendEntryAsync(Entry("other")));

        Assert.Equal(lines, File.ReadAllLines(LedgerFile).Length);
        var chain = Chain(Key);
        await chain.AppendEntryAsync(Entry("e2"));       // the right key still appends
        Assert.True(await chain.VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Malformed_Keyed_Tail_Blocks_Appends_But_Construction_And_Verification_Still_Work()
    {
        await Chain(Key).AppendEntryAsync(Entry("e1"));
        File.WriteAllText(LedgerFile, File.ReadAllText(LedgerFile).Replace("\"RedactedDetails\":[]", "\"RedactedDetails\":[null]"));

        var chain = Chain(Key);                                   // must not throw
        Assert.False(await chain.VerifyChainIntegrityAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => chain.AppendEntryAsync(Entry("e2")));
    }

    [Fact]
    public async Task Pii_Scrubber_Verifies_A_Keyed_Ledger_With_The_Key()
    {
        await Chain(Key).AppendEntryAsync(Entry("e1"));

        Assert.False((await new LedgerPiiScrubber(_dir).ScrubAsync(null, dryRun: true)).Succeeded);
        Assert.True((await new LedgerPiiScrubber(_dir, hmacKey: Key).ScrubAsync(null, dryRun: true)).Succeeded);
    }

    [Fact]
    public void Short_Keys_Are_Rejected()
        => Assert.Throws<ArgumentException>(() => Chain(new byte[16]));
}

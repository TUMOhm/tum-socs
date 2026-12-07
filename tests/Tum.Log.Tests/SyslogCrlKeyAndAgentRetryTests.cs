// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class SyslogCrlKeyAndAgentRetryTests
{
    private static readonly string[] ExpectedThreeSealed = ["first", "second", "third"];
    private static readonly string[] ExpectedFirstResumed = ["first"];
    private static readonly string[] ExpectedTwoSealed = ["second", "third"];
    private static readonly string[] ExpectedRetriedSealed = ["second", "third", "first"];
    private sealed class Ca : IDisposable
    {
        private readonly RSA _key;
        public X509Certificate2 Certificate { get; }

        public Ca(string name, RSA? key = null)
        {
            _key = key ?? RSA.Create(2048);
            var request = new CertificateRequest($"CN={name}", _key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            Certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        }

        public X509Certificate2 Issue(string cn)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return request.Create(Certificate, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(30), RandomNumberGenerator.GetBytes(12));
        }

        public byte[] Crl(params X509Certificate2[] revoked)
        {
            var builder = new CertificateRevocationListBuilder();
            foreach (var cert in revoked)
            {
                builder.AddEntry(cert, DateTimeOffset.UtcNow.AddMinutes(-1));
            }

            return builder.Build(Certificate, BigInteger.One, DateTimeOffset.UtcNow.AddDays(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, DateTimeOffset.UtcNow.AddMinutes(-2));
        }

        /// <summary>A hand-built, correctly signed CRL carrying one extra crlExtension.</summary>
        public byte[] CrlWithExtension(string oid, bool critical)
        {
            const string sha256Rsa = "1.2.840.113549.1.1.11";
            var tbs = new AsnWriter(AsnEncodingRules.DER);
            using (tbs.PushSequence())
            {
                tbs.WriteInteger(1);
                using (tbs.PushSequence())
                {
                    tbs.WriteObjectIdentifier(sha256Rsa);
                    tbs.WriteNull();
                }

                tbs.WriteEncodedValue(Certificate.SubjectName.RawData);
                tbs.WriteUtcTime(DateTimeOffset.UtcNow.AddMinutes(-2));
                tbs.WriteUtcTime(DateTimeOffset.UtcNow.AddDays(1));
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                using (tbs.PushSequence())
                using (tbs.PushSequence())
                {
                    tbs.WriteObjectIdentifier(oid);
                    if (critical)
                    {
                        tbs.WriteBoolean(true);
                    }

                    var value = new AsnWriter(AsnEncodingRules.DER);
                    value.WriteInteger(1);
                    tbs.WriteOctetString(value.Encode());
                }
            }

            byte[] tbsBytes = tbs.Encode();
            var outer = new AsnWriter(AsnEncodingRules.DER);
            using (outer.PushSequence())
            {
                outer.WriteEncodedValue(tbsBytes);
                using (outer.PushSequence())
                {
                    outer.WriteObjectIdentifier(sha256Rsa);
                    outer.WriteNull();
                }

                outer.WriteBitString(_key.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            }

            return outer.Encode();
        }

        public void Dispose()
        {
            Certificate.Dispose();
            _key.Dispose();
        }
    }

    private static ClientCertificateTrust.Snapshot Snapshot(X509Certificate2Collection roots, params ClientCertificateTrust.Crl[] crls)
        => new(roots, crls.ToDictionary(c => c.SignerKeyId), null);

    [Fact]
    public void During_A_Ca_Key_Rollover_The_Old_Keys_Crl_Does_Not_Vouch_For_The_New_Keys_Clients()
    {
        using var oldCa = new Ca("Syslog Rollover CA");
        using var newCa = new Ca("Syslog Rollover CA");   // same name, new key
        var roots = new X509Certificate2Collection { oldCa.Certificate, newCa.Certificate };
        using var newClient = newCa.Issue("forwarder-new");
        using var oldClient = oldCa.Issue("forwarder-old");

        var oldOnly = Snapshot(roots, ClientCertificateTrust.ParseAndVerify(oldCa.Crl(), roots));
        Assert.True(oldOnly.IsAllowed(oldClient, oldCa.Certificate, DateTimeOffset.UtcNow, out _));
        Assert.False(oldOnly.IsAllowed(newClient, newCa.Certificate, DateTimeOffset.UtcNow, out string why));
        Assert.Contains("no CRL", why, StringComparison.Ordinal);

        // The new key's CRL loads although the old certificate (same subject) comes first in the bundle.
        var parsed = ClientCertificateTrust.ParseAndVerify(newCa.Crl(newClient), roots);
        Assert.Equal(ClientCertificateTrust.KeyId(newCa.Certificate), parsed.SignerKeyId);
        Assert.False(Snapshot(roots, parsed).IsAllowed(newClient, newCa.Certificate, DateTimeOffset.UtcNow, out why));
        Assert.Contains("revoked", why, StringComparison.Ordinal);
    }

    [Fact]
    public void Two_Cas_Sharing_A_Key_Do_Not_Use_Each_Others_Crl()
    {
        using var shared = RSA.Create(2048);
        using var caA = new Ca("Syslog Shared Key CA A", shared);
        using var caB = new Ca("Syslog Shared Key CA B", shared);
        var roots = new X509Certificate2Collection { caA.Certificate, caB.Certificate };
        using var revokedByA = caA.Issue("forwarder-a");

        var crlA = ClientCertificateTrust.ParseAndVerify(caA.Crl(revokedByA), roots);
        var crlB = ClientCertificateTrust.ParseAndVerify(caB.Crl(), roots);   // omits A's serial
        Assert.NotEqual(crlA.SignerKeyId, crlB.SignerKeyId);
        Assert.False(Snapshot(roots, crlA, crlB).IsAllowed(revokedByA, caA.Certificate, DateTimeOffset.UtcNow, out string why));
        Assert.Contains("revoked", why, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("2.5.29.27", true)]    // deltaCRLIndicator
    [InlineData("2.5.29.27", false)]   // delta even if (wrongly) marked non-critical
    [InlineData("2.5.29.28", true)]    // issuingDistributionPoint: partitioned scope
    [InlineData("1.2.3.4.5", true)]    // any other critical extension
    public void A_Delta_Or_Unsupported_Critical_Crl_Is_Refused(string oid, bool critical)
    {
        using var ca = new Ca("Syslog Delta CA");
        var roots = new X509Certificate2Collection { ca.Certificate };
        Assert.ThrowsAny<CryptographicException>(() => ClientCertificateTrust.ParseAndVerify(ca.CrlWithExtension(oid, critical), roots));
    }

    [Fact]
    public void A_Non_Critical_Unknown_Crl_Extension_Is_Accepted()
    {
        using var ca = new Ca("Syslog Plain CA");
        var roots = new X509Certificate2Collection { ca.Certificate };
        Assert.NotNull(ClientCertificateTrust.ParseAndVerify(ca.CrlWithExtension("2.5.29.20", critical: false), roots));   // cRLNumber
    }

    [Fact]
    public void A_Crl_Loads_When_A_Same_Name_Ca_Of_The_Other_Key_Type_Is_Listed_First()
    {
        using var rsaCa = new Ca("Syslog Algorithm Rollover CA");
        using var ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Syslog Algorithm Rollover CA", ecKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var ecCa = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        byte[] ecCrl = new CertificateRevocationListBuilder().Build(ecCa, BigInteger.One, DateTimeOffset.UtcNow.AddDays(1), HashAlgorithmName.SHA256, thisUpdate: DateTimeOffset.UtcNow.AddMinutes(-2));

        // RSA -> ECDSA rollover with the old RSA CA first, and the reverse.
        Assert.Equal(ClientCertificateTrust.KeyId(ecCa),
            ClientCertificateTrust.ParseAndVerify(ecCrl, new X509Certificate2Collection { rsaCa.Certificate, ecCa }).SignerKeyId);
        Assert.Equal(ClientCertificateTrust.KeyId(rsaCa.Certificate),
            ClientCertificateTrust.ParseAndVerify(rsaCa.Crl(), new X509Certificate2Collection { ecCa, rsaCa.Certificate }).SignerKeyId);
    }

    [Fact]
    public async Task A_Batch_That_Repeats_An_Event_Id_Is_Rejected_Before_Anything_Seals()
    {
        var pipeline = new FlakyPipeline();
        var request = new AgentEventBatchRequest
        {
            Events = new[]
            {
                new AgentSubmittedEventDto { EventId = "e1", EventName = "AGENT.LOG_LINE", SourcePath = "first" },
                new AgentSubmittedEventDto { EventId = " e1 ", EventName = "AGENT.LOG_LINE", SourcePath = "again" },
                new AgentSubmittedEventDto { EventName = "AGENT.LOG_LINE", SourcePath = "no id" }
            }
        };

        Assert.IsType<BadRequestObjectResult>(await ControllerFor(pipeline).IngestEvents("agt-" + Guid.NewGuid().ToString("N"), request, agentToken: "token"));
        Assert.Empty(pipeline.Sealed);
    }

    [Theory]
    [InlineData("truncated")]   // END line missing
    [InlineData("bad-base64")]
    public void A_Damaged_Crl_Block_Fails_The_Load_Instead_Of_Being_Skipped(string damage)
    {
        using var ca = new Ca("Syslog Damaged CRL CA");
        using var revoked = ca.Issue("forwarder-revoked");
        string dir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "crl-" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(dir);
        try
        {
            string caPath = System.IO.Path.Combine(dir, "ca.pem");
            string crlPath = System.IO.Path.Combine(dir, "crl.pem");
            System.IO.File.WriteAllText(caPath, ca.Certificate.ExportCertificatePem());
            string older = new string(PemEncoding.Write("X509 CRL", ca.Crl()));
            string newer = new string(PemEncoding.Write("X509 CRL", ca.Crl(revoked)));

            // A valid two-CRL bundle loads.
            System.IO.File.WriteAllText(crlPath, older + "\n" + newer + "\n");
            Assert.Null(new ClientCertificateTrust(caPath, crlPath, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance).Current().Failure);

            string damaged = damage == "truncated"
                ? newer[..newer.IndexOf("-----END", StringComparison.Ordinal)]
                : newer.Replace("-----BEGIN X509 CRL-----\n", "-----BEGIN X509 CRL-----\n!!!!", StringComparison.Ordinal);
            System.IO.File.WriteAllText(crlPath, older + "\n" + damaged);
            Assert.ThrowsAny<CryptographicException>(() => new ClientCertificateTrust(caPath, crlPath, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance));
        }
        finally
        {
            System.IO.Directory.Delete(dir, recursive: true);
        }
    }

    private sealed class OneAgentFleet : IAgentFleetService
    {
        public AgentFleetSummaryResponse GetFleetSummary() => throw new NotSupportedException();
        public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null) => throw new NotSupportedException();
        public bool DeleteAgent(string agentId) => throw new NotSupportedException();

        public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request)
            => agentToken == "token" ? new AgentSummaryDto { AgentId = agentId, Hostname = "host01", IpAddress = "10.0.0.5" } : null;
    }

    /// <summary>Seals everything, except that the first batch fails its first entry after the rest sealed.</summary>
    private sealed class FlakyPipeline : IEventIngestionPipeline
    {
        public List<string> Sealed { get; } = new();
        private bool _failedOnce;

        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            var results = new List<IngestBatchResult>();
            for (int i = 0; i < entries.Count; i++)
            {
                if (i == 0 && !_failedOnce)
                {
                    _failedOnce = true;
                    results.Add(new IngestBatchResult(null, new System.IO.IOException("disk full")));
                    continue;
                }

                Sealed.Add(entries[i].RequestPath!);
                results.Add(new IngestBatchResult(new IngestLogResponse { LogId = Guid.NewGuid().ToString("N") }, null));
            }

            return Task.FromResult<IReadOnlyList<IngestBatchResult>>(results);
        }
    }

    /// <summary>Seals every entry; the first entry's evaluation fails once after it sealed. Optionally holds the first call.</summary>
    private sealed class SealThenFailPipeline : IEventIngestionPipeline
    {
        public List<string> Sealed { get; } = new();
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Hold { get; init; }
        private int _calls;

        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public async Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            bool first = Interlocked.Increment(ref _calls) == 1;
            lock (Sealed)
            {
                Sealed.AddRange(entries.Select(e => e.RequestPath!));
            }

            if (first && Hold)
            {
                Entered.TrySetResult();
                await Release.Task;
            }

            return entries.Select((e, i) => first && !Hold && i == 0
                ? new IngestBatchResult(null, new InvalidOperationException("canary report failed")) { SealedEntry = e }
                : new IngestBatchResult(new IngestLogResponse { LogId = Guid.NewGuid().ToString("N") }, null)).ToList();
        }

        public List<string> Resumed { get; } = new();

        public Task<IngestLogResponse> ResumeSealedAsync(TumLogEntry raw, TumLogEntry sealedEntry, CancellationToken cancellationToken = default)
        {
            Resumed.Add(sealedEntry.RequestPath!);
            return Task.FromResult(new IngestLogResponse { LogId = Guid.NewGuid().ToString("N") });
        }
    }

    private static AgentIngestController ControllerFor(IEventIngestionPipeline pipeline)
    {
        var http = new DefaultHttpContext();
        http.Request.Headers[AgentsController.AgentTokenHeaderName] = "token";
        return new AgentIngestController(new OneAgentFleet(), pipeline) { ControllerContext = new ControllerContext { HttpContext = http } };
    }

    private static AgentEventBatchRequest ThreeEvents() => new()
    {
        Events = new[]
        {
            new AgentSubmittedEventDto { EventId = "e1", EventName = "AGENT.LOG_LINE", SourcePath = "first" },
            new AgentSubmittedEventDto { EventId = "e2", EventName = "AGENT.LOG_LINE", SourcePath = "second" },
            new AgentSubmittedEventDto { EventId = "e3", EventName = "AGENT.LOG_LINE", SourcePath = "third" }
        }
    };

    [Fact]
    public async Task An_Event_Whose_Processing_Failed_After_Sealing_Is_Finished_Not_Sealed_Again_On_Retry()
    {
        var pipeline = new SealThenFailPipeline();
        string agentId = "agt-" + Guid.NewGuid().ToString("N");

        await Assert.ThrowsAsync<InvalidOperationException>(() => ControllerFor(pipeline).IngestEvents(agentId, ThreeEvents(), agentToken: "token"));
        Assert.Empty(pipeline.Resumed);

        Assert.IsType<OkObjectResult>(await ControllerFor(pipeline).IngestEvents(agentId, ThreeEvents(), agentToken: "token"));
        Assert.Equal(ExpectedThreeSealed, pipeline.Sealed);   // nothing appended twice
        Assert.Equal(ExpectedFirstResumed, pipeline.Resumed);                     // its processing finished on the retry

        Assert.IsType<OkObjectResult>(await ControllerFor(pipeline).IngestEvents(agentId, ThreeEvents(), agentToken: "token"));
        Assert.Equal(ExpectedFirstResumed, pipeline.Resumed);                     // and only once
    }

    [Fact]
    public async Task A_Retry_That_Overlaps_The_First_Attempt_Waits_For_It_Instead_Of_Sealing_Again()
    {
        var pipeline = new SealThenFailPipeline { Hold = true };
        string agentId = "agt-" + Guid.NewGuid().ToString("N");

        var firstAttempt = ControllerFor(pipeline).IngestEvents(agentId, ThreeEvents(), agentToken: "token");
        await pipeline.Entered.Task;
        var retry = ControllerFor(pipeline).IngestEvents(agentId, ThreeEvents(), agentToken: "token");
        await Task.Delay(100);
        pipeline.Release.SetResult();

        Assert.IsType<OkObjectResult>(await firstAttempt);
        Assert.IsType<OkObjectResult>(await retry);
        Assert.Equal(ExpectedThreeSealed, pipeline.Sealed);
    }

    [Fact]
    public async Task A_Retried_Batch_Does_Not_Seal_Again_The_Events_That_Sealed_Before_It_Failed()
    {
        var pipeline = new FlakyPipeline();
        string agentId = "agt-" + Guid.NewGuid().ToString("N");
        var request = new AgentEventBatchRequest
        {
            Events = new[]
            {
                new AgentSubmittedEventDto { EventId = "e1", EventName = "AGENT.LOG_LINE", SourcePath = "first" },
                new AgentSubmittedEventDto { EventId = "e2", EventName = "AGENT.LOG_LINE", SourcePath = "second" },
                new AgentSubmittedEventDto { EventId = "e3", EventName = "AGENT.LOG_LINE", SourcePath = "third" }
            }
        };

        AgentIngestController Controller()
        {
            var http = new DefaultHttpContext();
            http.Request.Headers[AgentsController.AgentTokenHeaderName] = "token";
            return new AgentIngestController(new OneAgentFleet(), pipeline) { ControllerContext = new ControllerContext { HttpContext = http } };
        }

        await Assert.ThrowsAsync<System.IO.IOException>(() => Controller().IngestEvents(agentId, request, agentToken: "token"));
        Assert.Equal(ExpectedTwoSealed, pipeline.Sealed);

        var ok = Assert.IsType<OkObjectResult>(await Controller().IngestEvents(agentId, request, agentToken: "token"));
        Assert.Equal(ExpectedRetriedSealed, pipeline.Sealed);   // only the failed one sealed on retry
        Assert.Equal(3, Assert.IsType<AgentEventBatchResponse>(ok.Value).IngestedCount);
    }
}

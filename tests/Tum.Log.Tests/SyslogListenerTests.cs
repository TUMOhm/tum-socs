// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>A real-time UDP throughput test: reported as skipped unless TUM_TEST_SYSLOG_PERF=1.</summary>
    public sealed class SyslogPerfFactAttribute : FactAttribute
    {
        public SyslogPerfFactAttribute()
        {
            if (Environment.GetEnvironmentVariable("TUM_TEST_SYSLOG_PERF") != "1")
            {
                Skip = "Sustained 5,000 EPS UDP perf test: set TUM_TEST_SYSLOG_PERF=1 and run in isolation to avoid kernel UDP buffer contention from parallel tests.";
            }
        }
    }

    public class SyslogFrameReaderTests
    {
        private static readonly string[] ExpectedOctetFrames = ["<13>1 a\nb", "<13>x"];
        private static readonly string[] ExpectedNewlineFrames = ["<13>first", "<13>second"];
        private static readonly string[] ExpectedSplitFrames = ["<13>hello", "<13>next"];
        private static readonly string[] ExpectedFallbackFrames = ["1234567 too many digits", "2026-11-28 plain line"];
        private const int Max = 1024;

        private static List<string> ReadAll(ref ReadOnlySequence<byte> buffer, out SyslogFrameStatus last)
        {
            var messages = new List<string>();
            while ((last = SyslogFrameReader.TryReadFrame(ref buffer, Max, out string? m)) == SyslogFrameStatus.Complete)
            {
                messages.Add(m!);
            }

            return messages;
        }

        private static ReadOnlySequence<byte> Bytes(string s) => new(Encoding.UTF8.GetBytes(s));

        [Fact]
        public void Octet_Counted_Frames_Are_Split_By_Length_Even_With_Embedded_Newlines()
        {
            var buffer = Bytes("9 <13>1 a\nb5 <13>x");
            var messages = ReadAll(ref buffer, out var last);

            Assert.Equal(ExpectedOctetFrames, messages);
            Assert.Equal(SyslogFrameStatus.Incomplete, last);
            Assert.True(buffer.IsEmpty);
        }

        [Fact]
        public void Newline_Framing_Strips_CR_And_Keeps_Partial_Tail()
        {
            var buffer = Bytes("<13>first\r\n<13>second\n<13>partial");
            var messages = ReadAll(ref buffer, out var last);

            Assert.Equal(ExpectedNewlineFrames, messages);
            Assert.Equal(SyslogFrameStatus.Incomplete, last);
            Assert.Equal("<13>partial", Encoding.UTF8.GetString(buffer));
        }

        [Fact]
        public void Incomplete_Octet_Frame_Waits_For_More_Bytes()
        {
            var buffer = Bytes("20 <13>short");
            Assert.Equal(SyslogFrameStatus.Incomplete, SyslogFrameReader.TryReadFrame(ref buffer, Max, out _));
            Assert.Equal(12, buffer.Length); // nothing consumed

            var digitsOnly = Bytes("12");
            Assert.Equal(SyslogFrameStatus.Incomplete, SyslogFrameReader.TryReadFrame(ref digitsOnly, Max, out _));
        }

        [Fact]
        public void Frame_Split_Across_Segments_Is_Reassembled()
        {
            var first = new Segment(Encoding.UTF8.GetBytes("9 <13>he"));
            var last = first.Append(Encoding.UTF8.GetBytes("llo<13>next\n"));
            var buffer = new ReadOnlySequence<byte>(first, 0, last, last.Memory.Length);

            var messages = ReadAll(ref buffer, out _);
            Assert.Equal(ExpectedSplitFrames, messages);
        }

        [Fact]
        public void Digits_Not_Followed_By_Space_Fall_Back_To_Newline_Framing()
        {
            var buffer = Bytes("1234567 too many digits\n2026-11-28 plain line\n");
            var messages = ReadAll(ref buffer, out _);
            Assert.Equal(ExpectedFallbackFrames, messages);
        }

        [Fact]
        public void Oversized_Frames_Are_Invalid()
        {
            var declared = Bytes("2048 <13>x");
            Assert.Equal(SyslogFrameStatus.Invalid, SyslogFrameReader.TryReadFrame(ref declared, Max, out _));

            var noNewline = Bytes(new string('a', Max + 1));
            Assert.Equal(SyslogFrameStatus.Invalid, SyslogFrameReader.TryReadFrame(ref noNewline, Max, out _));
        }

        [Theory]
        [InlineData("20 <13>short", true)]
        [InlineData("12", true)]
        [InlineData("<13>tail", false)]
        [InlineData("2026-11-28 plain", false)]
        [InlineData("1234567 x", false)]
        [InlineData("0 x", false)]
        public void StartsWithOctetCount_Recognizes_Length_Prefixes(string input, bool expected)
            => Assert.Equal(expected, SyslogFrameReader.StartsWithOctetCount(Bytes(input)));

        private sealed class Segment : ReadOnlySequenceSegment<byte>
        {
            public Segment(ReadOnlyMemory<byte> memory) => Memory = memory;

            public Segment Append(ReadOnlyMemory<byte> memory)
            {
                var next = new Segment(memory) { RunningIndex = RunningIndex + Memory.Length };
                Next = next;
                return next;
            }
        }
    }

    public class SyslogListenerServiceTests
    {
        private static readonly string[] ExpectedTenantRunNames = ["acme", "beta", "acme", "beta"];
        private static readonly int[] ExpectedTenantRunIndexes = [0, 1, 2, 3, 4];
        private static readonly int[] ExpectedThirdRunIndexes = [2, 3];
        private static readonly string[] ExpectedClientIps = ["127.0.0.1", "203.0.113.9", "127.0.0.1"];
        private static readonly string[] ExpectedObservedTenants = ["acme", "acme"];
        private const string SshdWithIp =
            "<38>Nov 28 10:15:30 web01 sshd[1234]: Failed password for root from 203.0.113.9 port 22 ssh2";

        private const string NoIp =
            "<14>1 2026-11-28T10:15:30Z host01 billing - - - nightly job finished";

        private static (SyslogListenerService Service, RecordingPipeline Pipeline) Create(Action<SyslogListenerOptions>? configure = null)
        {
            var options = new SyslogListenerOptions { BindAddress = "127.0.0.1", UdpPort = 0, TcpPort = 0 };
            configure?.Invoke(options);

            var pipeline = new RecordingPipeline();
            var services = new ServiceCollection();
            services.AddScoped<IEventIngestionPipeline>(_ => pipeline);
            var provider = services.BuildServiceProvider();

            var service = new SyslogListenerService(
                Options.Create(options),
                provider.GetRequiredService<IServiceScopeFactory>(),
                LogDecoderPipeline.CreateDefault(),
                NullLogger<SyslogListenerService>.Instance);
            return (service, pipeline);
        }

        [Fact]
        public void Interleaved_Tenants_Are_Submitted_As_Runs_In_Arrival_Order()
        {
            string[] tenants = ["acme", "beta", "acme", "acme", "beta"];

            var runs = SyslogListenerService.TenantRuns(tenants.Length, i => tenants[i]);

            // A1,B1,A2 stays A1,B1,A2: with tenancy off every run lands in one ledger, so regrouping would reorder it.
            Assert.Equal(ExpectedTenantRunNames, runs.Select(r => r.Tenant));
            Assert.Equal(ExpectedTenantRunIndexes, runs.SelectMany(r => r.Indexes));
            Assert.Equal(ExpectedThirdRunIndexes, runs[2].Indexes);
        }

        [Fact]
        public async Task Senders_In_A_Tenant_Range_Are_Ingested_As_That_Tenant()
        {
            var (service, pipeline) = Create(o =>
            {
                o.TcpPort = null;
                o.TenantSources = [new SyslogTenantSource { Cidr = "127.0.0.0/8", TenantId = "acme" }, new SyslogTenantSource { Cidr = "127.0.0.2/32", TenantId = "beta" },
                                   new SyslogTenantSource { Cidr = "::ffff:127.0.0.3/128", TenantId = "gamma" }];   // IPv4-mapped range
            });

            Assert.Equal("acme", service.TenantFor(IPAddress.Parse("127.0.0.1")));
            Assert.Equal("beta", service.TenantFor(IPAddress.Parse("127.0.0.2")));                   // most specific range wins
            Assert.Equal("acme", service.TenantFor(IPAddress.Parse("::ffff:127.0.0.1")));            // dual-mode sockets
            Assert.Equal("default", service.TenantFor(IPAddress.Parse("203.0.113.9")));
            Assert.Equal("gamma", service.TenantFor(IPAddress.Parse("127.0.0.3")));
            Assert.Equal("gamma", service.TenantFor(IPAddress.Parse("::ffff:127.0.0.3")));

            await service.StartAsync(CancellationToken.None);
            try
            {
                using var udp = new UdpClient();
                byte[] payload = Encoding.UTF8.GetBytes(SshdWithIp);
                await udp.SendAsync(payload, payload.Length, service.UdpEndpoint!);

                await pipeline.WaitForAsync(1);
                Assert.Equal(["acme"], pipeline.Tenants);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Theory]
        [InlineData("not-a-cidr", "acme")]
        [InlineData("10.0.0.0/8", "../etc")]
        public void Bad_Tenant_Sources_Stop_Startup(string cidr, string tenant)
            => Assert.Throws<InvalidOperationException>(() => Create(o => o.TenantSources = [new SyslogTenantSource { Cidr = cidr, TenantId = tenant }]));

        [Fact]
        public async Task Udp_Message_Is_Decoded_And_Ingested_With_Its_Own_Client_Ip()
        {
            var (service, pipeline) = Create(o => o.TcpPort = null);
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var udp = new UdpClient();
                byte[] payload = Encoding.UTF8.GetBytes(SshdWithIp);
                await udp.SendAsync(payload, payload.Length, service.UdpEndpoint!);

                var entry = Assert.Single(await pipeline.WaitForAsync(1));
                Assert.Equal("203.0.113.9", entry.ClientIp);
                Assert.Contains("Failed password", entry.PayloadSanitized);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Tcp_Accepts_Octet_Counted_Newline_And_Unterminated_Tail_Messages()
        {
            var (service, pipeline) = Create(o => o.UdpPort = null);
            await service.StartAsync(CancellationToken.None);
            try
            {
                using (var tcp = new TcpClient())
                {
                    await tcp.ConnectAsync(service.TcpEndpoint!);
                    var stream = tcp.GetStream();
                    string octet = $"{Encoding.UTF8.GetByteCount(SshdWithIp)} {SshdWithIp}";
                    await stream.WriteAsync(Encoding.UTF8.GetBytes(octet + NoIp + "\n" + NoIp));
                }

                // The first frame is octet-counted, so the next one starts immediately after it.
                var entries = await pipeline.WaitForAsync(2);
                Assert.Equal("203.0.113.9", entries[0].ClientIp);
                Assert.Equal("127.0.0.1", entries[1].ClientIp); // no address in the message: sender's address
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Newline_Framed_Tcp_Stream_Ingests_Each_Line_Including_Unterminated_Tail()
        {
            var (service, pipeline) = Create(o => o.UdpPort = null);
            await service.StartAsync(CancellationToken.None);
            try
            {
                using (var tcp = new TcpClient())
                {
                    await tcp.ConnectAsync(service.TcpEndpoint!);
                    await tcp.GetStream().WriteAsync(Encoding.UTF8.GetBytes($"{NoIp}\r\n{SshdWithIp}\n{NoIp}"));
                }

                var entries = await pipeline.WaitForAsync(3);
                Assert.Equal(ExpectedClientIps, entries.Select(e => e.ClientIp));
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Truncated_Octet_Frame_At_End_Of_Stream_Is_Not_Ingested()
        {
            var (service, pipeline) = Create(o => o.UdpPort = null);
            await service.StartAsync(CancellationToken.None);
            try
            {
                using (var truncated = new TcpClient())
                {
                    await truncated.ConnectAsync(service.TcpEndpoint!);
                    await truncated.GetStream().WriteAsync(Encoding.UTF8.GetBytes("200 <13>1 cut short"));
                }

                using (var valid = new TcpClient())
                {
                    await valid.ConnectAsync(service.TcpEndpoint!);
                    await valid.GetStream().WriteAsync(Encoding.UTF8.GetBytes(NoIp));
                }

                var entry = Assert.Single(await pipeline.WaitForAsync(1));
                Assert.Contains("nightly job finished", entry.PayloadSanitized);
                await Task.Delay(200);
                Assert.Single(pipeline.Entries);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Short_Lived_Connections_Do_Not_Accumulate()
        {
            var (service, pipeline) = Create(o => o.UdpPort = null);
            await service.StartAsync(CancellationToken.None);
            try
            {
                byte[] payload = Encoding.UTF8.GetBytes(NoIp);
                for (int i = 0; i < 50; i++)
                {
                    using var tcp = new TcpClient();
                    await tcp.ConnectAsync(service.TcpEndpoint!);
                    await tcp.GetStream().WriteAsync(payload);
                }

                // Wait for all 50 connections to be accepted and processed before asserting cleanup.
                await pipeline.WaitForAsync(50);

                var deadline = DateTime.UtcNow.AddSeconds(5);
                while (service.OpenTcpConnections > 0 && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(20);
                }

                Assert.Equal(0, service.OpenTcpConnections);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Oversized_Tcp_Frame_Closes_The_Connection()
        {
            var (service, pipeline) = Create(o => o.UdpPort = null);
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(service.TcpEndpoint!);
                var stream = tcp.GetStream();
                await stream.WriteAsync(Encoding.UTF8.GetBytes($"{LogDecoderPipeline.MaxRawLogLength + 1} x"));

                Assert.True(await ServerClosedAsync(stream));
                Assert.Empty(pipeline.Entries);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Connections_Beyond_The_Limit_Are_Closed()
        {
            var (service, _) = Create(o => { o.UdpPort = null; o.MaxTcpConnections = 1; });
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var first = new TcpClient();
                await first.ConnectAsync(service.TcpEndpoint!);
                await Task.Delay(100); // let the listener accept and hold the only slot

                using var second = new TcpClient();
                await second.ConnectAsync(service.TcpEndpoint!);
                Assert.True(await ServerClosedAsync(second.GetStream()));
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Partial_Frame_Exceeding_Deadline_Is_Closed_Despite_Ongoing_Writes()
        {
            var (service, _) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpIdleTimeoutSeconds = 30;
                o.PartialFrameTimeoutSeconds = 1;
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(service.TcpEndpoint!);
                var stream = client.GetStream();

                // Send partial frame bytes every 300ms; idle timeout would keep renewing,
                // but the fixed partial-frame deadline must close the connection.
                var deadline = DateTime.UtcNow.AddSeconds(5);
                bool closed = false;
                while (DateTime.UtcNow < deadline)
                {
                    try
                    {
                        await stream.WriteAsync("<14>partial"u8.ToArray());
                        await stream.FlushAsync();
                        await Task.Delay(300);
                    }
                    catch (IOException)
                    {
                        closed = true;
                        break;
                    }
                }

                if (!closed)
                {
                    closed = await ServerClosedAsync(stream);
                }

                Assert.True(closed);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Per_Peer_Connection_Limit_Rejects_Excess_Connections_From_Same_Ip()
        {
            var (service, _) = Create(o =>
            {
                o.UdpPort = null;
                o.MaxTcpConnections = 4;
                o.MaxTcpConnectionsPerPeer = 1;
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var first = new TcpClient();
                await first.ConnectAsync(service.TcpEndpoint!);
                await Task.Delay(100);

                using var second = new TcpClient();
                await second.ConnectAsync(service.TcpEndpoint!);
                Assert.True(await ServerClosedAsync(second.GetStream()));
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Partial_Frame_Deadline_Resets_When_Previous_Frame_Completes_In_Same_Read()
        {
            var (service, pipeline) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpIdleTimeoutSeconds = 30;
                o.PartialFrameTimeoutSeconds = 3;
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(service.TcpEndpoint!);
                var stream = client.GetStream();

                // Frame A starts at t=0 (3s deadline, generous margin against CI scheduler jitter).
                await stream.WriteAsync("<14>first"u8.ToArray());
                await stream.FlushAsync();
                await Task.Delay(1700);

                // Complete frame A and start frame B in the same write at t~1.7s.
                // Wait for frame A to be ingested so we know the server processed this read and anchored
                // frame B's 3s deadline to t~1.7s rather than t=0s.
                await stream.WriteAsync(" message\n<14>second"u8.ToArray());
                await stream.FlushAsync();
                await pipeline.WaitForAsync(1);
                await Task.Delay(1700);

                // Total elapsed since A started is >=3.4s (>3s), but only ~1.7s since B started (<3s).
                await stream.WriteAsync(" message\n"u8.ToArray());
                await stream.FlushAsync();

                var ingested = await pipeline.WaitForAsync(1);
                Assert.Equal(2, ingested.Count);
                Assert.Contains("first message", ingested[0].PayloadSanitized);
                Assert.Contains("second message", ingested[1].PayloadSanitized);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Udp_Overflow_Is_Dropped_And_Counted_While_Ingestion_Is_Blocked()
        {
            var (service, pipeline) = Create(o => { o.TcpPort = null; o.QueueCapacity = 1; });
            pipeline.Block();
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var udp = new UdpClient();
                byte[] payload = Encoding.UTF8.GetBytes(NoIp);
                for (int i = 0; i < 50; i++)
                {
                    await udp.SendAsync(payload, payload.Length, service.UdpEndpoint!);
                }

                var deadline = DateTime.UtcNow.AddSeconds(5);
                while (service.DroppedMessages == 0 && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(20);
                }

                Assert.True(service.DroppedMessages > 0);
            }
            finally
            {
                pipeline.Unblock();
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Accepted_Messages_Are_Drained_On_Shutdown()
        {
            var (service, pipeline) = Create(o => o.UdpPort = null);
            pipeline.Block();
            await service.StartAsync(CancellationToken.None);

            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync(service.TcpEndpoint!);
                await tcp.GetStream().WriteAsync(Encoding.UTF8.GetBytes($"{NoIp}\n{NoIp}\n{NoIp}\n"));
            }

            await Task.Delay(200); // messages are queued behind the blocked pipeline
            var stopping = service.StopAsync(CancellationToken.None);
            pipeline.Unblock();
            await stopping;

            Assert.Equal(3, pipeline.Entries.Count);
            Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
        }

        [Fact]
        public async Task Messages_Left_Queued_Past_The_Drain_Deadline_Are_Counted()
        {
            var (service, pipeline) = Create(o => o.UdpPort = null);
            pipeline.Block();
            await service.StartAsync(CancellationToken.None);

            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync(service.TcpEndpoint!);
                var stream = tcp.GetStream();
                await stream.WriteAsync(Encoding.UTF8.GetBytes($"{NoIp}\n{NoIp}\n{NoIp}\n"));
                await Task.Delay(300);   // the consumer takes these and waits on the blocked pipeline
                await stream.WriteAsync(Encoding.UTF8.GetBytes($"{NoIp}\n{NoIp}\n{NoIp}\n"));
                await Task.Delay(300);   // these stay queued
            }

            var stopping = service.StopAsync(CancellationToken.None);
            await Task.Delay(TimeSpan.FromSeconds(6));   // past the 5 s drain deadline
            pipeline.Unblock();
            await stopping;

            Assert.True(service.AbortedOnShutdown > 0);
            Assert.Equal(6, pipeline.Entries.Count + service.AbortedOnShutdown);   // nothing accepted goes uncounted
        }

        [Fact]
        public void Listener_Is_Registered_Only_When_A_Port_Is_Configured()
        {
            static bool HasListener(Dictionary<string, string?> extra)
            {
                var values = new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = Path.Combine(Path.GetTempPath(), "syslog_di_" + Guid.NewGuid().ToString("N")),
                    ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_fast_test"
                };
                foreach (var kv in extra) values[kv.Key] = kv.Value;

                var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
                var services = new ServiceCollection();
                services.AddSiemInfrastructure(configuration);
                return services.Any(d => d.ServiceType == typeof(SyslogListenerService));
            }

            Assert.False(HasListener(new Dictionary<string, string?>()));
            Assert.True(HasListener(new Dictionary<string, string?> { ["Siem:Syslog:UdpPort"] = "5514" }));
            Assert.True(HasListener(new Dictionary<string, string?> { ["Siem:Syslog:TcpPort"] = "5514" }));
        }

        // ---- RFC 5425 (syslog over TLS) ----

        private static X509Certificate2 SelfSignedCertificate(out RSA key)
        {
            key = RSA.Create(2048);
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        }

        private static string WritePfx(X509Certificate2 certificate, string password)
        {
            string path = Path.Combine(Path.GetTempPath(), "syslog_tls_" + Guid.NewGuid().ToString("N") + ".pfx");
            File.WriteAllBytes(path, certificate.Export(X509ContentType.Pkcs12, password));
            return path;
        }

        /// <summary>
        /// close_notify, then wait for the server to close. An abrupt close with unread TLS 1.3 session tickets makes the
        /// client send RST, and Windows discards data the server had received but not yet read.
        /// </summary>
        private static async Task CloseGracefullyAsync(SslStream tls)
        {
            await tls.ShutdownAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                var buffer = new byte[256];
                while (await tls.ReadAsync(buffer, timeout.Token) > 0)
                {
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
            }
        }

        private static async Task<SslStream> ConnectTlsAsync(IPEndPoint endpoint, X509Certificate2 expected)
        {
            var tcp = new TcpClient();
            await tcp.ConnectAsync(endpoint);
            var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                (_, presented, _, _) => presented != null && presented.GetCertHashString() == expected.GetCertHashString());
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            });
            return tls;
        }

        [Fact]
        public async Task Tls_Listener_Ingests_Octet_Counted_Messages()
        {
            using var certificate = SelfSignedCertificate(out var key);
            using var _ = key;
            string pfx = WritePfx(certificate, "pfx-pass");
            var (service, pipeline) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpPort = null;
                o.TlsPort = 0;
                o.TlsCertificatePath = pfx;
                o.TlsCertificatePassword = "pfx-pass";
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                await using (var tls = await ConnectTlsAsync(service.TlsEndpoint!, certificate))
                {
                    string frame = $"{Encoding.UTF8.GetByteCount(SshdWithIp)} {SshdWithIp}";
                    await tls.WriteAsync(Encoding.UTF8.GetBytes(frame + frame));
                    await CloseGracefullyAsync(tls);
                }

                var entries = await pipeline.WaitForAsync(2);
                Assert.All(entries, e => Assert.Equal("203.0.113.9", e.ClientIp));
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
                File.Delete(pfx);
            }
        }

        [Fact]
        public async Task Plaintext_Client_On_The_Tls_Port_Is_Rejected_And_Nothing_Is_Ingested()
        {
            using var certificate = SelfSignedCertificate(out var key);
            using var _ = key;
            string pfx = WritePfx(certificate, "pfx-pass");
            var (service, pipeline) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpPort = null;
                o.TlsPort = 0;
                o.TlsCertificatePath = pfx;
                o.TlsCertificatePassword = "pfx-pass";
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(service.TlsEndpoint!);
                var stream = tcp.GetStream();
                await stream.WriteAsync(Encoding.UTF8.GetBytes(SshdWithIp + "\n"));

                Assert.True(await ServerClosedAsync(stream));
                await Task.Delay(200);
                Assert.Empty(pipeline.Entries);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
                File.Delete(pfx);
            }
        }

        [Fact]
        public async Task Pem_Certificate_And_Key_Are_Accepted()
        {
            using var certificate = SelfSignedCertificate(out var key);
            using var _ = key;
            string certPath = Path.Combine(Path.GetTempPath(), "syslog_tls_" + Guid.NewGuid().ToString("N") + ".crt");
            string keyPath = Path.ChangeExtension(certPath, ".key");
            File.WriteAllText(certPath, certificate.ExportCertificatePem());
            File.WriteAllText(keyPath, key.ExportPkcs8PrivateKeyPem());
            var (service, pipeline) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpPort = null;
                o.TlsPort = 0;
                o.TlsCertificatePath = certPath;
                o.TlsCertificateKeyPath = keyPath;
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                await using (var tls = await ConnectTlsAsync(service.TlsEndpoint!, certificate))
                {
                    await tls.WriteAsync(Encoding.UTF8.GetBytes($"{Encoding.UTF8.GetByteCount(NoIp)} {NoIp}"));
                    await CloseGracefullyAsync(tls);
                }

                Assert.Single(await pipeline.WaitForAsync(1));
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
                File.Delete(certPath);
                File.Delete(keyPath);
            }
        }

        private static (X509Certificate2 Ca, X509Certificate2 Client) IssueClientCertificate(string caName, string? eku = "1.3.6.1.5.5.7.3.2")
        {
            using var caKey = RSA.Create(2048);
            var caRequest = new CertificateRequest($"CN={caName}", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));

            var clientKey = RSA.Create(2048);
            var clientRequest = new CertificateRequest("CN=forwarder01", clientKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            if (eku != null)
            {
                clientRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(eku) }, false));
            }

            using var issued = clientRequest.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(30), Guid.NewGuid().ToByteArray());
            // Round-trip through PKCS#12 so the private key is usable for the TLS client handshake on every platform.
            var client = new X509Certificate2(issued.CopyWithPrivateKey(clientKey).Export(X509ContentType.Pkcs12));
            return (ca, client);
        }

        private static async Task<bool> TlsSendAsync(IPEndPoint endpoint, X509Certificate2 server, X509Certificate2? clientCertificate, string message)
        {
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(endpoint);
                await using var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                    (_, presented, _, _) => presented != null && presented.GetCertHashString() == server.GetCertHashString());
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    // TLS 1.2 for the client-auth handshake: Windows SChannel cannot sign a TLS 1.3 client CertificateVerify
                    // with a CAPI-stored test key. The server itself accepts 1.2 and 1.3.
                    EnabledSslProtocols = SslProtocols.Tls12,
                    ClientCertificates = clientCertificate == null ? null : new X509CertificateCollection { clientCertificate },
                    // Always offer our certificate: SChannel otherwise filters it against the issuers the server lists.
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => clientCertificate!
                });
                await tls.WriteAsync(Encoding.UTF8.GetBytes($"{Encoding.UTF8.GetByteCount(message)} {message}"));
                await tls.FlushAsync();
                await CloseGracefullyAsync(tls);
                return true;
            }
            catch (Exception ex) when (ex is AuthenticationException or IOException)
            {
                return false;
            }
        }

        [Fact]
        public async Task Mutual_Tls_Accepts_Only_Senders_With_A_Certificate_From_The_Configured_Ca()
        {
            using var server = SelfSignedCertificate(out var serverKey);
            using var _ = serverKey;
            string pfx = WritePfx(server, "pfx-pass");
            var (ca, trustedClient) = IssueClientCertificate("Syslog Sender CA");
            var (_, untrustedClient) = IssueClientCertificate("Some Other CA");
            string caPath = Path.Combine(Path.GetTempPath(), "syslog_ca_" + Guid.NewGuid().ToString("N") + ".pem");
            File.WriteAllText(caPath, ca.ExportCertificatePem());

            var (service, pipeline) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpPort = null;
                o.TlsPort = 0;
                o.TlsCertificatePath = pfx;
                o.TlsCertificatePassword = "pfx-pass";
                o.TlsClientCaPath = caPath;
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                await TlsSendAsync(service.TlsEndpoint!, server, clientCertificate: null, NoIp);
                await TlsSendAsync(service.TlsEndpoint!, server, untrustedClient, NoIp);
                Assert.True(await TlsSendAsync(service.TlsEndpoint!, server, trustedClient, SshdWithIp));

                var entry = Assert.Single(await pipeline.WaitForAsync(1));
                Assert.Equal("203.0.113.9", entry.ClientIp);   // only the trusted sender's message
                await Task.Delay(200);
                Assert.Single(pipeline.Entries);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
                File.Delete(pfx);
                File.Delete(caPath);
                ca.Dispose();
                trustedClient.Dispose();
                untrustedClient.Dispose();
            }
        }

        [Fact]
        public async Task Mutual_Tls_Rejects_A_Ca_Issued_Certificate_Without_An_Explicit_ClientAuth_Eku()
        {
            using var server = SelfSignedCertificate(out var serverKey);
            using var _ = serverKey;
            string pfx = WritePfx(server, "pfx-pass");
            var (ca, noEkuClient) = IssueClientCertificate("Syslog Sender CA", eku: null);
            string caPath = Path.Combine(Path.GetTempPath(), "syslog_ca_" + Guid.NewGuid().ToString("N") + ".pem");
            File.WriteAllText(caPath, ca.ExportCertificatePem());
            var (service, pipeline) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpPort = null;
                o.TlsPort = 0;
                o.TlsCertificatePath = pfx;
                o.TlsCertificatePassword = "pfx-pass";
                o.TlsClientCaPath = caPath;
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                await TlsSendAsync(service.TlsEndpoint!, server, noEkuClient, NoIp);
                await Task.Delay(300);
                Assert.Empty(pipeline.Entries);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
                File.Delete(pfx);
                File.Delete(caPath);
                ca.Dispose();
                noEkuClient.Dispose();
            }
        }

        /// <summary>A CA that may sign CRLs, and leaf client certificates it issues (PKCS#12 round-tripped for SslStream).</summary>
        private sealed class CrlCa : IDisposable
        {
            private readonly AsymmetricAlgorithm _key;
            public X509Certificate2 Certificate { get; }

            public CrlCa(string name, bool ecdsa = false)
            {
                CertificateRequest request;
                if (ecdsa)
                {
                    var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                    _key = ec;
                    request = new CertificateRequest($"CN={name}", ec, HashAlgorithmName.SHA256);
                }
                else
                {
                    var rsa = RSA.Create(2048);
                    _key = rsa;
                    request = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }

                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
                Certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
            }

            public X509Certificate2 Issue(string cn)
            {
                using var key = RSA.Create(2048);
                var request = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
                using var issued = _key is ECDsa ec
                    ? request.Create(Certificate.SubjectName, X509SignatureGenerator.CreateForECDsa(ec), DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(30), RandomNumberGenerator.GetBytes(12))
                    : request.Create(Certificate, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(30), RandomNumberGenerator.GetBytes(12));
                return new X509Certificate2(issued.CopyWithPrivateKey(key).Export(X509ContentType.Pkcs12));
            }

            public byte[] Crl(DateTimeOffset nextUpdate, params X509Certificate2[] revoked)
            {
                var builder = new CertificateRevocationListBuilder();
                foreach (var cert in revoked)
                {
                    builder.AddEntry(cert, DateTimeOffset.UtcNow.AddMinutes(-1));
                }

                return builder.Build(Certificate, System.Numerics.BigInteger.One, nextUpdate, HashAlgorithmName.SHA256,
                    _key is RSA ? RSASignaturePadding.Pkcs1 : null, DateTimeOffset.UtcNow.AddMinutes(-2));
            }

            public void Dispose()
            {
                Certificate.Dispose();
                _key.Dispose();
            }
        }

        private static string Pem(byte[] crl) => new string(PemEncoding.Write("X509 CRL", crl));

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void A_Crl_Is_Parsed_And_Verified_Against_Its_Issuing_Ca(bool ecdsa)
        {
            using var ca = new CrlCa("Syslog CRL CA", ecdsa);
            using var other = new CrlCa("Other CA");
            using var revoked = ca.Issue("revoked-forwarder");
            using var good = ca.Issue("good-forwarder");
            byte[] crl = ca.Crl(DateTimeOffset.UtcNow.AddDays(1), revoked);
            var roots = new X509Certificate2Collection { ca.Certificate };

            var parsed = ClientCertificateTrust.ParseAndVerify(crl, roots);
            var snapshot = new ClientCertificateTrust.Snapshot(roots, new Dictionary<string, ClientCertificateTrust.Crl> { [parsed.SignerKeyId] = parsed }, null);
            Assert.False(snapshot.IsAllowed(revoked, ca.Certificate, DateTimeOffset.UtcNow, out string why));
            Assert.Contains("revoked", why, StringComparison.Ordinal);
            Assert.True(snapshot.IsAllowed(good, ca.Certificate, DateTimeOffset.UtcNow, out _));

            // Past nextUpdate: fail closed. A leaf from an issuer without a CRL: fail closed.
            Assert.False(snapshot.IsAllowed(good, ca.Certificate, DateTimeOffset.UtcNow.AddDays(2), out why));
            Assert.Contains("expired", why, StringComparison.Ordinal);
            using var foreign = other.Issue("foreign");
            Assert.False(snapshot.IsAllowed(foreign, other.Certificate, DateTimeOffset.UtcNow, out why));
            Assert.Contains("no CRL", why, StringComparison.Ordinal);

            // A tampered CRL, or one signed by a CA that is not configured, does not load.
            byte[] tampered = (byte[])crl.Clone();
            tampered[^5] ^= 0x01;
            Assert.ThrowsAny<CryptographicException>(() => ClientCertificateTrust.ParseAndVerify(tampered, roots));
            Assert.ThrowsAny<CryptographicException>(() => ClientCertificateTrust.ParseAndVerify(other.Crl(DateTimeOffset.UtcNow.AddDays(1)), roots));
        }

        [Fact]
        public async Task Mutual_Tls_Rejects_Revoked_Senders_And_Picks_Up_A_New_Crl_Without_A_Restart()
        {
            using var server = SelfSignedCertificate(out var serverKey);
            using var _ = serverKey;
            string pfx = WritePfx(server, "pfx-pass");
            using var ca = new CrlCa("Syslog CRL CA");
            using var revoked = ca.Issue("stolen-forwarder");
            using var good = ca.Issue("forwarder01");
            string caPath = Path.Combine(Path.GetTempPath(), "syslog_ca_" + Guid.NewGuid().ToString("N") + ".pem");
            string crlPath = Path.Combine(Path.GetTempPath(), "syslog_crl_" + Guid.NewGuid().ToString("N") + ".pem");
            File.WriteAllText(caPath, ca.Certificate.ExportCertificatePem());
            File.WriteAllText(crlPath, Pem(ca.Crl(DateTimeOffset.UtcNow.AddDays(1), revoked)));

            var (service, pipeline) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpPort = null;
                o.TlsPort = 0;
                o.TlsCertificatePath = pfx;
                o.TlsCertificatePassword = "pfx-pass";
                o.TlsClientCaPath = caPath;
                o.TlsClientCrlPath = crlPath;
            });
            await service.StartAsync(CancellationToken.None);
            try
            {
                await TlsSendAsync(service.TlsEndpoint!, server, revoked, NoIp);
                Assert.True(await TlsSendAsync(service.TlsEndpoint!, server, good, SshdWithIp));
                var entry = Assert.Single(await pipeline.WaitForAsync(1));
                Assert.Equal("203.0.113.9", entry.ClientIp);   // only the non-revoked sender got through

                // Revoke the good sender too: the new CRL applies on the next handshake after the file changes.
                File.WriteAllText(crlPath, Pem(ca.Crl(DateTimeOffset.UtcNow.AddDays(1), revoked, good)));
                File.SetLastWriteTimeUtc(crlPath, DateTime.UtcNow.AddSeconds(5));
                await Task.Delay(1200);   // reload check runs at most once a second
                await TlsSendAsync(service.TlsEndpoint!, server, good, SshdWithIp);
                await Task.Delay(300);
                Assert.Single(pipeline.Entries);
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
                File.Delete(pfx);
                File.Delete(caPath);
                File.Delete(crlPath);
            }
        }

        [Fact]
        public async Task A_Crl_Path_Without_A_Client_Ca_Or_A_Bad_Crl_Fails_Start_Up()
        {
            using var server = SelfSignedCertificate(out var serverKey);
            using var _ = serverKey;
            string pfx = WritePfx(server, "pfx-pass");
            using var ca = new CrlCa("Syslog CRL CA");
            using var other = new CrlCa("Other CA");
            string caPath = Path.Combine(Path.GetTempPath(), "syslog_ca_" + Guid.NewGuid().ToString("N") + ".pem");
            string crlPath = Path.Combine(Path.GetTempPath(), "syslog_crl_" + Guid.NewGuid().ToString("N") + ".pem");
            File.WriteAllText(caPath, ca.Certificate.ExportCertificatePem());
            File.WriteAllText(crlPath, Pem(other.Crl(DateTimeOffset.UtcNow.AddDays(1))));   // signed by a CA we do not trust
            try
            {
                var (noCa, _) = Create(o => { o.UdpPort = null; o.TcpPort = null; o.TlsPort = 0; o.TlsCertificatePath = pfx; o.TlsCertificatePassword = "pfx-pass"; o.TlsClientCrlPath = crlPath; });
                await Assert.ThrowsAsync<InvalidOperationException>(() => noCa.StartAsync(CancellationToken.None));

                var (badCrl, _) = Create(o => { o.UdpPort = null; o.TcpPort = null; o.TlsPort = 0; o.TlsCertificatePath = pfx; o.TlsCertificatePassword = "pfx-pass"; o.TlsClientCaPath = caPath; o.TlsClientCrlPath = crlPath; });
                await Assert.ThrowsAnyAsync<CryptographicException>(() => badCrl.StartAsync(CancellationToken.None));
            }
            finally
            {
                File.Delete(pfx);
                File.Delete(caPath);
                File.Delete(crlPath);
            }
        }

        [Fact]
        public void ClientAuth_Eku_Must_Be_Explicit()
        {
            var (ca1, withEku) = IssueClientCertificate("A");
            var (ca2, noEku) = IssueClientCertificate("B", eku: null);
            var (ca3, serverOnly) = IssueClientCertificate("C", eku: "1.3.6.1.5.5.7.3.1");
            using (ca1) using (ca2) using (ca3) using (withEku) using (noEku) using (serverOnly)
            {
                Assert.True(SyslogListenerService.HasExplicitClientAuthEku(withEku));
                Assert.False(SyslogListenerService.HasExplicitClientAuthEku(noEku));
                Assert.False(SyslogListenerService.HasExplicitClientAuthEku(serverOnly));
            }
        }

        [Fact]
        public void Pem_Bundle_Intermediates_Are_Kept_For_The_Server_Chain()
        {
            using var rootKey = RSA.Create(2048);
            var rootRequest = new CertificateRequest("CN=Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));

            using var intermediateKey = RSA.Create(2048);
            var intermediateRequest = new CertificateRequest("CN=Intermediate", intermediateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var intermediatePublic = intermediateRequest.Create(root, DateTimeOffset.UtcNow.AddMinutes(-4), DateTimeOffset.UtcNow.AddMinutes(50), Guid.NewGuid().ToByteArray());
            using var intermediate = intermediatePublic.CopyWithPrivateKey(intermediateKey);

            using var leafKey = RSA.Create(2048);
            var leafRequest = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var leaf = leafRequest.Create(intermediate, DateTimeOffset.UtcNow.AddMinutes(-3), DateTimeOffset.UtcNow.AddMinutes(40), Guid.NewGuid().ToByteArray());

            string certPath = Path.Combine(Path.GetTempPath(), "syslog_tls_" + Guid.NewGuid().ToString("N") + ".crt");
            string keyPath = Path.ChangeExtension(certPath, ".key");
            File.WriteAllText(certPath, leaf.ExportCertificatePem() + "\n" + intermediatePublic.ExportCertificatePem());
            File.WriteAllText(keyPath, leafKey.ExportPkcs8PrivateKeyPem());
            try
            {
                var (loadedLeaf, intermediates) = SyslogListenerService.LoadTlsCertificate(new SyslogListenerOptions
                {
                    TlsCertificatePath = certPath,
                    TlsCertificateKeyPath = keyPath
                });
                using (loadedLeaf)
                {
                    Assert.True(loadedLeaf.HasPrivateKey);
                    Assert.Equal(leaf.Thumbprint, loadedLeaf.Thumbprint);
                    var only = Assert.Single(intermediates);
                    Assert.Equal(intermediatePublic.Thumbprint, only.Thumbprint);
                }
            }
            finally
            {
                File.Delete(certPath);
                File.Delete(keyPath);
            }
        }

        [Fact]
        public async Task Tls_Port_Without_A_Certificate_Fails_Start_Up()
        {
            var (service, _) = Create(o =>
            {
                o.UdpPort = null;
                o.TcpPort = null;
                o.TlsPort = 0;
                o.TlsCertificatePath = Path.Combine(Path.GetTempPath(), "missing_" + Guid.NewGuid().ToString("N") + ".pfx");
            });

            await Assert.ThrowsAsync<InvalidOperationException>(() => service.StartAsync(CancellationToken.None));
        }

        [Fact]
        public async Task Parallel_Batch_Decode_Preserves_Arrival_Order_Over_Tcp()
        {
            var (service, pipeline) = Create(o => o.UdpPort = null);
            pipeline.Block();
            await service.StartAsync(CancellationToken.None);
            try
            {
                // Queue > ParallelDecodeThreshold (32) messages while the consumer is blocked so they decode as one parallel batch.
                const int count = 120;
                using (var tcp = new TcpClient())
                {
                    await tcp.ConnectAsync(service.TcpEndpoint!);
                    var sb = new StringBuilder();
                    for (int i = 0; i < count; i++)
                    {
                        sb.Append($"<134>1 2026-12-04T12:00:00Z host01 app 1001 - - order_check seq={i}\n");
                    }

                    await tcp.GetStream().WriteAsync(Encoding.UTF8.GetBytes(sb.ToString()));
                }

                await Task.Delay(200);
                pipeline.Unblock();

                var entries = await pipeline.WaitForAsync(count);
                Assert.Equal(count, entries.Count);
                for (int i = 0; i < count; i++)
                {
                    Assert.Contains($"seq={i}", entries[i].PayloadSanitized, StringComparison.Ordinal);
                }
            }
            finally
            {
                pipeline.Unblock();
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Udp_Drops_When_Byte_Budget_Is_Exceeded_Even_With_Large_QueueCapacity()
        {
            var (service, pipeline) = Create(o =>
            {
                o.TcpPort = null;
                o.QueueCapacity = 50_000;
                o.MaxQueueBytes = 256;   // fits ~1-2 messages at UTF-16 length * 2
            });
            pipeline.Block();
            await service.StartAsync(CancellationToken.None);
            try
            {
                using var udp = new UdpClient();
                byte[] payload = Encoding.UTF8.GetBytes(NoIp);
                for (int i = 0; i < 50; i++)
                {
                    await udp.SendAsync(payload, payload.Length, service.UdpEndpoint!);
                }

                var deadline = DateTime.UtcNow.AddSeconds(5);
                while (service.DroppedMessages == 0 && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(20);
                }

                Assert.True(service.DroppedMessages > 0);
            }
            finally
            {
                pipeline.Unblock();
                await service.StopAsync(CancellationToken.None);
            }
        }

        [Fact]
        public async Task Uncontended_LogMany_Batch_Seals_In_A_Single_Group_Commit_Fsync()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "ts123_batch_fsync_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                var options = new TumLogOptions
                {
                    StorageDirectory = tempDir,
                    EnableAutoPiiMasking = true,
                    EnableThreatDetection = true,
                    EnableMerkleChaining = true
                };
                var ledger = new TamperProofLogChain(options);
                var dispatcher = new LogSinkDispatcher(options, ledger);
                var engine = new TumLogEngine(storage: ledger, sinkDispatcher: dispatcher, options: options);

                var entries = Enumerable.Range(0, 128).Select(i => new TumLogEntry
                {
                    EventName = "SYSLOG.EVENT",
                    ClientIp = "10.0.0.1",
                    PayloadSanitized = $"batch group commit check seq={i}",
                    TimestampUtc = DateTimeOffset.UtcNow
                }).ToList();

                var sealedEntries = await Task.WhenAll(engine.LogMany(entries));

                Assert.Equal(128, sealedEntries.Length);
                Assert.Equal(128, ledger.TotalEntryCount);
                Assert.Equal(1, ledger.SealedBatchCount);
                Assert.True(await ledger.VerifyChainIntegrityAsync());
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [Fact]
        public async Task Syslog_Real_Pipeline_Ingests_Batch_With_Zero_Drops_And_Intact_Worm_Chain()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "ts123_real_tcp_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                var (service, ledger, _) = CreateRealPipelineService(tempDir, o =>
                {
                    o.BindAddress = "127.0.0.1";
                    o.UdpPort = null;
                    o.TcpPort = 0;
                });

                const int totalMessages = 500;
                await service.StartAsync(CancellationToken.None);
                try
                {
                    using (var tcp = new TcpClient())
                    {
                        await tcp.ConnectAsync(service.TcpEndpoint!);
                        var sb = new StringBuilder(totalMessages * 80);
                        for (int i = 0; i < totalMessages; i++)
                        {
                            sb.Append($"<134>1 2026-12-04T12:00:00Z qa-host app 1001 - - TS123_DETERMINISTIC seq={i}\n");
                        }

                        await tcp.GetStream().WriteAsync(Encoding.UTF8.GetBytes(sb.ToString()));
                    }

                    var deadline = DateTime.UtcNow.AddSeconds(15);
                    while (service.IngestedMessages < totalMessages && DateTime.UtcNow < deadline)
                    {
                        await Task.Delay(20);
                    }
                }
                finally
                {
                    await service.StopAsync(CancellationToken.None);
                }

                Assert.Equal(0, service.DroppedMessages);
                Assert.Equal(0, service.AbortedOnShutdown);
                Assert.Equal(totalMessages, service.IngestedMessages);
                Assert.Equal(totalMessages, ledger.TotalEntryCount);
                Assert.True(await ledger.VerifyChainIntegrityAsync());
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [SyslogPerfFact]
        [Trait("Category", "SyslogPerf")]
        public async Task Sustained_Udp_5000_Eps_Ingests_With_Zero_Queue_Drops_And_Intact_Worm_Chain()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "ts123_udp_5k_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                var (service, ledger, pipeline) = CreateRealPipelineService(tempDir, o =>
                {
                    o.BindAddress = "127.0.0.1";
                    o.UdpPort = 0;
                });

                var decoder = LogDecoderPipeline.CreateDefault();

                // Warm up JIT before measuring sustained 5,000 EPS over 5 s.
                await pipeline.IngestBatchAsync(
                    Enumerable.Range(0, 32)
                        .Select(i => decoder.Decode($"<134>1 2026-12-04T12:00:00Z qa-host app 1001 - - warmup seq={i}").ToTumLogEntry("syslog"))
                        .ToList());

                const int totalDatagrams = 25_000;
                const double durationSeconds = 5.0;
                var payloads = Enumerable.Range(0, totalDatagrams)
                    .Select(i => Encoding.UTF8.GetBytes($"<134>1 2026-12-04T12:00:00Z qa-host app 1001 - - TS123UDP seq={i}"))
                    .ToArray();

                await service.StartAsync(CancellationToken.None);
                try
                {
                    using var udp = new UdpClient();
                    var sw = Stopwatch.StartNew();
                    for (int i = 0; i < totalDatagrams; i++)
                    {
                        await udp.SendAsync(payloads[i], payloads[i].Length, service.UdpEndpoint!);
                        if ((i + 1) % 10 == 0)
                        {
                            double targetMs = (i + 1) * (durationSeconds * 1000.0 / totalDatagrams);
                            while (sw.Elapsed.TotalMilliseconds < targetMs)
                            {
                                Thread.SpinWait(50);
                            }
                        }
                    }

                    // Give the loopback socket a brief window to deliver the final in-flight datagrams before StopAsync cancels ReceiveUdpAsync.
                    var receiveDeadline = DateTime.UtcNow.AddSeconds(5);
                    while (service.IngestedMessages < totalDatagrams && DateTime.UtcNow < receiveDeadline)
                    {
                        await Task.Delay(20);
                    }
                }
                finally
                {
                    await service.StopAsync(CancellationToken.None);
                }

                Assert.Equal(0, service.DroppedMessages);
                Assert.Equal(0, service.AbortedOnShutdown);
                Assert.Equal(totalDatagrams, service.IngestedMessages);
                Assert.Equal(totalDatagrams + 32, ledger.TotalEntryCount);
                Assert.True(await ledger.VerifyChainIntegrityAsync());
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [Fact]
        public async Task Post_Seal_Error_Inside_Real_Pipeline_Resumes_Without_Duplicate_Worm_Append()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "ts126_real_resume_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                var canary = new FaultOnceCanaryService();
                var (service, ledger, _) = CreateRealPipelineService(tempDir, o =>
                {
                    o.BindAddress = "127.0.0.1";
                    o.UdpPort = null;
                    o.TcpPort = 0;
                    o.TenantSources = new List<SyslogTenantSource> { new SyslogTenantSource { Cidr = "127.0.0.1/32", TenantId = "acme" } };
                }, canary);

                await service.StartAsync(CancellationToken.None);
                try
                {
                    using (var tcp = new TcpClient())
                    {
                        await tcp.ConnectAsync(service.TcpEndpoint!);
                        var line = "<134>1 2026-12-04T12:00:00Z edge-fw app 1001 - - GET /admin CANARY-TS126\n";
                        await tcp.GetStream().WriteAsync(Encoding.UTF8.GetBytes(line));
                    }

                    var deadline = DateTime.UtcNow.AddSeconds(10);
                    while (service.IngestedMessages < 1 && DateTime.UtcNow < deadline)
                    {
                        await Task.Delay(20);
                    }
                }
                finally
                {
                    await service.StopAsync(CancellationToken.None);
                }

                Assert.Equal(1, service.IngestedMessages);
                Assert.Equal(0, service.FailedSeals);
                Assert.Equal(0, service.UnprocessedSealedMessages);
                Assert.Equal(0, service.AbortedOnShutdown);
                Assert.Equal(1, ledger.TotalEntryCount);
                Assert.True(await ledger.VerifyChainIntegrityAsync());
                Assert.Equal(2, canary.Attempts);
                Assert.Equal(1, canary.Succeeded);
                Assert.Equal(ExpectedObservedTenants, canary.ObservedTenants);
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [Fact]
        public async Task Post_Seal_Error_Inside_Real_Pipeline_Preserves_List_Order_When_Resumed()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "ts126_real_order_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                var canary = new FaultOnceCanaryService();
                var (service, ledger, _) = CreateRealPipelineService(tempDir, o =>
                {
                    o.BindAddress = "127.0.0.1";
                    o.UdpPort = null;
                    o.TcpPort = 0;
                    o.TenantSources = new List<SyslogTenantSource> { new SyslogTenantSource { Cidr = "127.0.0.1/32", TenantId = "acme" } };
                }, canary);

                await service.StartAsync(CancellationToken.None);
                try
                {
                    using (var tcp = new TcpClient())
                    {
                        await tcp.ConnectAsync(service.TcpEndpoint!);
                        var batch =
                            "<134>1 2026-12-04T12:00:00Z edge-fw app 1001 - - FIRST CANARY-TS126\n" +
                            "<134>1 2026-12-04T12:00:00Z edge-fw app 1002 - - SECOND CANARY-TS126\n";
                        await tcp.GetStream().WriteAsync(Encoding.UTF8.GetBytes(batch));
                    }

                    var deadline = DateTime.UtcNow.AddSeconds(10);
                    while (service.IngestedMessages < 2 && DateTime.UtcNow < deadline)
                    {
                        await Task.Delay(20);
                    }
                }
                finally
                {
                    await service.StopAsync(CancellationToken.None);
                }

                Assert.Equal(2, service.IngestedMessages);
                Assert.Equal(0, service.FailedSeals);
                Assert.Equal(0, service.UnprocessedSealedMessages);
                Assert.Equal(2, ledger.TotalEntryCount);
                Assert.True(await ledger.VerifyChainIntegrityAsync());

                // First entry's initial attempt failed; both entries must then succeed in list order (FIRST then SECOND).
                Assert.Equal(3, canary.Attempts);
                Assert.Equal(2, canary.Succeeded);
                Assert.Equal(canary.AttemptedLogIds.Distinct().ToList(), canary.SucceededLogIds);
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [Fact]
        public async Task Persistent_Post_Seal_And_Pre_Seal_Failures_Are_Counted_And_Logged_Separately()
        {
            var pipeline = new SplitFailurePipeline();
            var logger = new RecordingLogger<SyslogListenerService>();
            var services = new ServiceCollection();
            services.AddScoped<IEventIngestionPipeline>(_ => pipeline);
            var provider = services.BuildServiceProvider();

            var service = new SyslogListenerService(
                Options.Create(new SyslogListenerOptions { BindAddress = "127.0.0.1", UdpPort = null, TcpPort = 0 }),
                provider.GetRequiredService<IServiceScopeFactory>(),
                LogDecoderPipeline.CreateDefault(),
                logger);

            await service.StartAsync(CancellationToken.None);
            try
            {
                using (var tcp = new TcpClient())
                {
                    await tcp.ConnectAsync(service.TcpEndpoint!);
                    var batch = new StringBuilder()
                        .Append("<134>1 2026-12-04T12:00:00Z host app 1 - - PRE_SEAL_FAIL\n")
                        .Append("<134>1 2026-12-04T12:00:00Z host app 2 - - POST_SEAL_FAIL\n")
                        .Append("<134>1 2026-12-04T12:00:00Z host app 3 - - OK_MSG\n")
                        .ToString();
                    await tcp.GetStream().WriteAsync(Encoding.UTF8.GetBytes(batch));
                }

                var deadline = DateTime.UtcNow.AddSeconds(10);
                while ((service.IngestedMessages + service.FailedSeals + service.UnprocessedSealedMessages) < 3
                    && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(20);
                }
            }
            finally
            {
                await service.StopAsync(CancellationToken.None);
            }

            Assert.Equal(1, service.IngestedMessages);
            Assert.Equal(1, service.FailedSeals);
            Assert.Equal(1, service.UnprocessedSealedMessages);
            Assert.Equal(0, service.AbortedOnShutdown);
            Assert.Equal(1, pipeline.ResumedCount);
            Assert.Contains(logger.Entries, e => e.Level == LogLevel.Error && e.Message.Contains("before sealing in ledger", StringComparison.Ordinal));
            Assert.Contains(logger.Entries, e => e.Level == LogLevel.Error && e.Message.Contains("post-seal resume failed", StringComparison.Ordinal));
        }

        [Fact]
        public async Task Post_Seal_Cancellation_During_Shutdown_Drain_Counts_Unprocessed_Without_Dropping_Remaining_Results()
        {
            var pipeline = new ShutdownPostSealCancelPipeline();
            var services = new ServiceCollection();
            services.AddScoped<IEventIngestionPipeline>(_ => pipeline);
            var provider = services.BuildServiceProvider();

            var service = new SyslogListenerService(
                Options.Create(new SyslogListenerOptions { BindAddress = "127.0.0.1", UdpPort = null, TcpPort = 0 }),
                provider.GetRequiredService<IServiceScopeFactory>(),
                LogDecoderPipeline.CreateDefault(),
                NullLogger<SyslogListenerService>.Instance);

            await service.StartAsync(CancellationToken.None);
            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync(service.TcpEndpoint!);
                var stream = tcp.GetStream();
                await stream.WriteAsync(Encoding.UTF8.GetBytes("<134>1 2026-12-04T12:00:00Z host app 1 - - HOLD_BATCH_1\n"));
                await pipeline.HoldingBatch.Task.WaitAsync(TimeSpan.FromSeconds(5));

                await stream.WriteAsync(Encoding.UTF8.GetBytes(
                    "<134>1 2026-12-04T12:00:00Z host app 1 - - CANCEL_AFTER_SEAL\n" +
                    "<134>1 2026-12-04T12:00:00Z host app 2 - - SUCCEEDED_IN_SAME_BATCH\n"));
            }

            // Wait for the already-accepted TCP connection handler to finish reading and queueing both frames.
            var drainQueueDeadline = DateTime.UtcNow.AddSeconds(5);
            while (service.OpenTcpConnections > 0 && DateTime.UtcNow < drainQueueDeadline)
            {
                await Task.Delay(10);
            }

            Assert.Equal(0, service.OpenTcpConnections);
            pipeline.ReleaseHold.TrySetResult();
            await pipeline.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var stopping = service.StopAsync(CancellationToken.None);
            await pipeline.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(10));
            pipeline.Release.TrySetResult();
            await stopping;

            Assert.Equal(1, service.UnprocessedSealedMessages);
            Assert.Equal(2, service.IngestedMessages);
            Assert.Equal(0, service.FailedSeals);
            Assert.Equal(0, pipeline.ResumedCount);
        }

        private static (SyslogListenerService Service, TamperProofLogChain Ledger, EventIngestionPipeline Pipeline) CreateRealPipelineService(
            string storageDir,
            Action<SyslogListenerOptions> configure,
            Tum.Siem.Application.Ports.Detection.ICanaryTokenService? canaryService = null)
        {
            var tumOptions = new TumLogOptions
            {
                StorageDirectory = storageDir,
                EnableAutoPiiMasking = true,
                EnableThreatDetection = true,
                EnableMerkleChaining = true,
                Environment = "Production",
                ApplicationName = "TUM-OpenSIEM-Core"
            };
            var siemOptions = Options.Create(new SiemServerOptions
            {
                StorageDirectory = storageDir,
                RulesDirectory = FindRulesDirectory() ?? "nonexistent_rules",
                EnableAutoPiiMasking = true,
                EnableThreatDetection = true,
                EnableMerkleChaining = true,
                AlertRiskThreshold = 70.0
            });

            var pii = new TumPiiSanitizer(tumOptions);
            var threat = new TumThreatDetector(tumOptions);
            var outbound = new OutboundLeakDetector(pii, tumOptions);
            var ledger = new TamperProofLogChain(tumOptions);
            var dispatcher = new LogSinkDispatcher(tumOptions, ledger);
            var engine = new TumLogEngine(pii, threat, outbound, ledger, dispatcher, new EndpointRegistry(), tumOptions);

            var sigma = new SigmaRuleEngine();
            var ruleLoader = new SigmaRuleLoaderService(sigma, siemOptions, NullLogger<SigmaRuleLoaderService>.Instance);
            ruleLoader.LoadAllRules();

            var pipeline = new EventIngestionPipeline(
                engine,
                sigma,
                new DynamicRiskEngine(),
                new ThreatAnalyticsEngine(ledger, sigma, options: tumOptions),
                new NoopAlertDispatcher(),
                siemOptions,
                NullLogger<EventIngestionPipeline>.Instance,
                new SmartSamplingGovernor(),
                new IdentityRiskScorer(),
                new BehavioralAnalyzer(lineage: new ProcessLineageTracker()),
                canaryService ?? new CanaryTokenService(siemOptions, NullLogger<CanaryTokenService>.Instance),
                piiSanitizer: pii);

            var services = new ServiceCollection();
            services.AddScoped<IEventIngestionPipeline>(_ => pipeline);
            var provider = services.BuildServiceProvider();

            var options = new SyslogListenerOptions();
            configure(options);
            var service = new SyslogListenerService(
                Options.Create(options),
                provider.GetRequiredService<IServiceScopeFactory>(),
                LogDecoderPipeline.CreateDefault(),
                NullLogger<SyslogListenerService>.Instance);

            return (service, ledger, pipeline);
        }

        private static string? FindRulesDirectory()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null)
            {
                string candidate = Path.Combine(dir.FullName, "rules");
                if (Directory.Exists(candidate))
                {
                    return candidate;
                }

                dir = dir.Parent;
            }

            return null;
        }

        private sealed class NoopAlertDispatcher : IAlertDispatcher
        {
            public void RegisterChannel(AlertChannelConfig config) { }
            public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default) => Task.FromResult(0);
            public void Dispose() { }
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }

        private static async Task<bool> ServerClosedAsync(NetworkStream stream)
        {
            var buffer = new byte[16];
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                return await stream.ReadAsync(buffer, timeout.Token) == 0;
            }
            catch (IOException)
            {
                return true; // connection reset
            }
        }

        private sealed class RecordingPipeline : IEventIngestionPipeline
        {
            private readonly ConcurrentQueue<TumLogEntry> _entries = new();
            private readonly ConcurrentQueue<string> _tenants = new();

            /// <summary>The tenant scope each entry was ingested under, in order.</summary>
            public IReadOnlyList<string> Tenants => _tenants.ToList();
            private readonly SemaphoreSlim _signal = new(0);
            private volatile TaskCompletionSource _gate = CompletedGate();

            public IReadOnlyList<TumLogEntry> Entries => _entries.ToList();

            public void Block() => _gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            public void Unblock() => _gate.TrySetResult();

            public async Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            {
                await _gate.Task;
                _tenants.Enqueue(Tum.Siem.Domain.Entities.Identity.TenantScope.Current ?? "default");
                _entries.Enqueue(entry);
                _signal.Release();
                return new IngestLogResponse();
            }

            public async Task<IReadOnlyList<TumLogEntry>> WaitForAsync(int count)
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                for (int i = 0; i < count; i++)
                {
                    await _signal.WaitAsync(timeout.Token);
                }

                return Entries;
            }

            private static TaskCompletionSource CompletedGate()
            {
                var tcs = new TaskCompletionSource();
                tcs.SetResult();
                return tcs;
            }
        }

        private sealed class FaultOnceCanaryService : Tum.Siem.Application.Ports.Detection.ICanaryTokenService
        {
            private readonly Tum.Siem.Domain.Entities.Detection.CanaryTokenDto _token = new()
            {
                Id = "canary-ts126",
                Kind = Tum.Siem.Domain.Entities.Detection.CanaryTokenKinds.ApiKey,
                Label = "ts126-test",
                Value = "CANARY-TS126"
            };
            private int _attempts;
            private int _succeeded;
            private readonly ConcurrentQueue<string> _observedTenants = new();
            private readonly ConcurrentQueue<string> _attemptedLogIds = new();
            private readonly ConcurrentQueue<string> _succeededLogIds = new();

            public int Attempts => Volatile.Read(ref _attempts);
            public int Succeeded => Volatile.Read(ref _succeeded);
            public IReadOnlyList<string> ObservedTenants => _observedTenants.ToList();
            public IReadOnlyList<string> AttemptedLogIds => _attemptedLogIds.ToList();
            public IReadOnlyList<string> SucceededLogIds => _succeededLogIds.ToList();

            public Tum.Siem.Domain.Entities.Detection.CanaryTokenDto Mint(Tum.Siem.Domain.Entities.Detection.MintCanaryTokenRequest request, string? actor) => _token;
            public IReadOnlyList<Tum.Siem.Domain.Entities.Detection.CanaryTokenDto> List() => new[] { _token };
            public bool Revoke(string id) => false;
            public Tum.Siem.Domain.Entities.Detection.CanaryTokenDto? FindDecoyRoute(string? path) => null;
            public Tum.Siem.Domain.Entities.Detection.CanaryTokenDto? FindIn(string? text)
                => text != null && text.Contains(_token.Value, StringComparison.Ordinal) ? _token : null;

            public Task ReportTriggerAsync(Tum.Siem.Domain.Entities.Detection.CanaryTokenDto token, string channel, string sourceIp, string context, CancellationToken cancellationToken = default)
            {
                _observedTenants.Enqueue(Tum.Siem.Domain.Entities.Identity.TenantScope.Current ?? "default");
                // context format from EventIngestionPipeline: "event {sealedEntry.LogId} {sealedEntry.EventName}"
                var parts = context.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                string? logId = parts.Length >= 2 ? parts[1] : null;
                if (logId != null)
                {
                    _attemptedLogIds.Enqueue(logId);
                }

                if (Interlocked.Increment(ref _attempts) == 1)
                {
                    throw new InvalidOperationException("Simulated transient canary dispatch failure after seal.");
                }

                if (logId != null)
                {
                    _succeededLogIds.Enqueue(logId);
                }

                Interlocked.Increment(ref _succeeded);
                return Task.CompletedTask;
            }
        }

        private sealed class SplitFailurePipeline : IEventIngestionPipeline
        {
            private int _resumed;
            public int ResumedCount => Volatile.Read(ref _resumed);

            public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
                => throw new NotSupportedException();

            public Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            {
                var results = new List<IngestBatchResult>(entries.Count);
                foreach (var entry in entries)
                {
                    string raw = entry.PayloadSanitized ?? string.Empty;
                    if (raw.Contains("PRE_SEAL_FAIL", StringComparison.Ordinal))
                    {
                        results.Add(new IngestBatchResult(null, new InvalidOperationException("pre-seal storage error")));
                    }
                    else if (raw.Contains("POST_SEAL_FAIL", StringComparison.Ordinal))
                    {
                        results.Add(new IngestBatchResult(null, new InvalidOperationException("post-seal canary error")) { SealedEntry = entry });
                    }
                    else
                    {
                        results.Add(new IngestBatchResult(new IngestLogResponse { LogId = entry.LogId }, null));
                    }
                }

                return Task.FromResult<IReadOnlyList<IngestBatchResult>>(results);
            }

            public Task<IngestLogResponse> ResumeSealedAsync(TumLogEntry raw, TumLogEntry sealedEntry, CancellationToken cancellationToken = default)
            {
                Interlocked.Increment(ref _resumed);
                throw new InvalidOperationException("persistent post-seal resume error");
            }
        }

        private sealed class ShutdownPostSealCancelPipeline : IEventIngestionPipeline
        {
            private int _call;
            private int _resumed;
            public int ResumedCount => Volatile.Read(ref _resumed);
            public TaskCompletionSource HoldingBatch { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource ReleaseHold { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource Cancelled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

            public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
                => throw new NotSupportedException();

            public async Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            {
                if (Interlocked.Increment(ref _call) == 1)
                {
                    HoldingBatch.TrySetResult();
                    await ReleaseHold.Task;
                    return entries.Select(e => new IngestBatchResult(new IngestLogResponse { LogId = e.LogId }, null)).ToList();
                }

                Started.TrySetResult();
                try
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    Cancelled.TrySetResult();
                }

                await Release.Task;
                return entries.Select((e, i) => i == 0
                    ? new IngestBatchResult(null, new OperationCanceledException(cancellationToken)) { SealedEntry = e }
                    : new IngestBatchResult(new IngestLogResponse { LogId = e.LogId }, null)).ToList();
            }

            public Task<IngestLogResponse> ResumeSealedAsync(TumLogEntry raw, TumLogEntry sealedEntry, CancellationToken cancellationToken = default)
            {
                Interlocked.Increment(ref _resumed);
                return Task.FromResult(new IngestLogResponse { LogId = sealedEntry.LogId });
            }
        }

        private sealed class RecordingLogger<T> : ILogger<T>
        {
            private readonly ConcurrentQueue<(LogLevel Level, string Message)> _entries = new();
            public IReadOnlyList<(LogLevel Level, string Message)> Entries => _entries.ToList();

            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => _entries.Enqueue((logLevel, formatter(state, exception)));
        }
    }
}

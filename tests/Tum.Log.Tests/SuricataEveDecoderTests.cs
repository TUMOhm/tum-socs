using Tum.Log.Infrastructure.Decoders.Packs;
using Xunit;

namespace Tum.Log.Tests
{
    public class SuricataEveDecoderTests
    {
        [Fact]
        public void TryDecode_AlertEvent_NormalizesSeverityAndFields()
        {
            string eve = """{"timestamp":"2026-12-13T10:00:00.000Z","event_type":"alert","src_ip":"192.0.2.10","dest_ip":"198.51.100.5","src_port":51234,"dest_port":443,"proto":"TCP","alert":{"severity":1,"category":"A Network Trojan was detected","signature":"ET MALWARE CobaltStrike Beacon"}}""";

            bool ok = SuricataEveDecoder.TryDecode(eve, out var entry);
            Assert.True(ok);
            Assert.NotNull(entry);
            Assert.Equal("Critical", entry!.Severity);
            Assert.Equal("192.0.2.10", entry.ClientIp);
            Assert.Equal("ET MALWARE CobaltStrike Beacon", entry.Attributes!["suricata.alert.signature"]);
            Assert.Equal("198.51.100.5", entry.Attributes["dst_ip"]);
        }

        [Fact]
        public void TryDecode_DnsEvent_ExtractsQueryName()
        {
            string eve = """{"event_type":"dns","src_ip":"10.0.0.5","dest_ip":"8.8.8.8","proto":"UDP","dns":{"rrname":"c2.evil.example"}}""";

            bool ok = SuricataEveDecoder.TryDecode(eve, out var entry);
            Assert.True(ok);
            Assert.NotNull(entry);
            Assert.Equal("c2.evil.example", entry!.Attributes!["dns.question.name"]);
        }

        [Fact]
        public void TryDecode_HttpAndAlertNoiseFilteringAndInvalidInputs()
        {
            Assert.False(SuricataEveDecoder.TryDecode("", out _));
            Assert.False(SuricataEveDecoder.TryDecode("[1,2]", out _));
            Assert.False(SuricataEveDecoder.TryDecode("{bad-json", out _));

            string httpEve = """{"event_type":"http","src_ip":"10.0.0.8","http":{"hostname":"api.example.com","url":"/v1/login"}}""";
            Assert.True(SuricataEveDecoder.TryDecode(httpEve, out var httpEntry));
            Assert.Equal("api.example.com", httpEntry!.Attributes!["http.host"]);
            Assert.Equal("/v1/login", httpEntry.Attributes["http.url"]);

            string warnAlert = """{"event_type":"alert","alert":{"severity":2,"category":"Potentially Bad Traffic","signature":"ET SCAN"}}""";
            Assert.True(SuricataEveDecoder.TryDecode(warnAlert, out var warnEntry));
            Assert.Equal("Warning", warnEntry!.Severity);

            string noisyMisc = """{"event_type":"alert","alert":{"severity":3,"category":"Misc Activity","signature":"Noise"}}""";
            Assert.False(SuricataEveDecoder.TryDecode(noisyMisc, out _));
            Assert.True(SuricataEveDecoder.TryDecode(noisyMisc, out var allowedNoise, new SuricataEveDecodeOptions(FilterNoisyInfoAlerts: false)));
            Assert.Equal("Information", allowedNoise!.Severity);

            string sev4 = """{"event_type":"alert","alert":{"severity":4,"signature":"Low"}}""";
            Assert.False(SuricataEveDecoder.TryDecode(sev4, out _));
        }
    }
}

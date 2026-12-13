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
    }
}

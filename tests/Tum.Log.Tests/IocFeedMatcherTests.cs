using System;
using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Log.Infrastructure.ThreatIntel;
using Xunit;

namespace Tum.Log.Tests
{
    public class IocFeedMatcherTests
    {
        [Fact]
        public void LoadMispJson_MatchesIpDomainAndHash_AndRespectsFeedToggle()
        {
            var matcher = new IocFeedMatcher();
            string mispJson = """
            {
              "response": {
                "Attribute": [
                  { "type": "ip-dst", "value": "198.51.100.42", "comment": "C2 server" },
                  { "type": "domain", "value": "evil-c2.example", "comment": "Phishing domain" },
                  { "type": "sha256", "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "comment": "Dropper" }
                ]
              }
            }
            """;

            int loaded = matcher.LoadMispJson("MISP-Default", mispJson);
            Assert.Equal(3, loaded);

            var entry = new TumLogEntry
            {
                ClientIp = "198.51.100.42",
                Attributes = new Dictionary<string, string>
                {
                    ["dns.question.name"] = "sub.evil-c2.example.",
                    ["sha256"] = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
                }
            };

            var matches = matcher.Match(entry);
            Assert.Equal(3, matches.Count);
            Assert.Contains(matches, m => m.Type == IocType.IpAddress && m.MatchedValue == "198.51.100.42");
            Assert.Contains(matches, m => m.Type == IocType.Domain && m.MatchedValue == "evil-c2.example");
            Assert.Contains(matches, m => m.Type == IocType.Hash);

            // Disable feed -> 0 matches
            Assert.True(matcher.SetFeedEnabled("MISP-Default", false));
            Assert.Empty(matcher.Match(entry));
        }

        [Fact]
        public void LoadAbuseChCsv_SkipsCommentsAndHeaders_AndRespectsCap()
        {
            var matcher = new IocFeedMatcher();
            string csv = """
            # Abuse.ch Feodo Tracker
            # first_seen,dst_ip,dst_port
            2026-01-01,203.0.113.10,443
            2026-01-02,203.0.113.11,8080
            2026-01-03,203.0.113.12,8443
            """;

            int loaded = matcher.LoadAbuseChCsv("AbuseCh-Feodo", csv, IocType.IpAddress, valueColumnIndex: 1, maxIndicators: 2);
            Assert.Equal(2, loaded);

            var hit = matcher.Match(new TumLogEntry { ClientIp = "203.0.113.10" });
            Assert.Single(hit);
            Assert.Equal("AbuseCh-Feodo", hit[0].FeedName);

            var cappedMiss = matcher.Match(new TumLogEntry { ClientIp = "203.0.113.12" });
            Assert.Empty(cappedMiss);
        }

        [Fact]
        public void LoadMispJson_RootArrayAndTopLevelAttributeAndUrls_AndStatuses()
        {
            var matcher = new IocFeedMatcher();
            Assert.Equal(0, matcher.LoadMispJson("", "{}"));
            Assert.Equal(0, matcher.LoadMispJson("f", "{}"));
            Assert.Equal(0, matcher.LoadAbuseChCsv("", "a,b", IocType.IpAddress));
            Assert.False(matcher.SetFeedEnabled(" ", true));
            Assert.Empty(matcher.Match(null!));

            string topAttr = """{"Attribute":[{"type":"url","value":"https://bad.example/payload"},{"type":"ip-dst|port","value":"192.0.2.5|443"},{"type":"ip-dst|port","value":"192.0.2.6"},{"type":"unknown","value":"x"},{"type":"domain","value":""}]}""";
            Assert.Equal(2, matcher.LoadMispJson("MISP-Top", topAttr));

            string rootArray = """[{"type":"hostname","value":"exact.evil.test"}]""";
            Assert.Equal(1, matcher.LoadMispJson("MISP-Arr", rootArray, maxIndicators: 1));

            string csvHeaders = "id,dst_ip\n1,url\nshortline\n2,https://urlhaus.test/bin";
            Assert.Equal(1, matcher.LoadAbuseChCsv("URLhaus", csvHeaders, IocType.Url, valueColumnIndex: 1));

            var statuses = matcher.GetFeedStatuses();
            Assert.Equal(4, statuses.Count);

            var entry = new TumLogEntry
            {
                Attributes = new Dictionary<string, string>
                {
                    ["src_ip"] = "192.0.2.6",
                    ["domain"] = "exact.evil.test",
                    ["url"] = "https://bad.example/payload"
                }
            };
            var hits = matcher.Match(entry);
            Assert.Equal(3, hits.Count);
        }
    }
}

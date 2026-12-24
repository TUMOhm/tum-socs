// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.DTOs;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// Verification suite for the built-in Thai/SEA enterprise declarative YAML decoder packs
/// (Wave 1: FortiGate, Palo Alto PAN-OS, Sophos Firewall, MikroTik RouterOS, Microsoft 365 / Entra ID;
/// Wave 2: Cisco ASA/FTD, Check Point, Huawei USG, CrowdStrike Falcon, SentinelOne, Sangfor NGAF).
/// </summary>
public sealed class SeaDecoderPacksTests
{
    public const int ExpectedBuiltInPackCount = 33;

    private static readonly (string PackId, string FixtureFile, string Product, string Service, string Category)[] PackExpectations =
    [
        // Wave 1 (11 packs across 5 vendor families)
        ("fortigate-syslog", "fortigate-syslog.samples.txt", "fortigate", "fortios", "firewall"),
        ("paloalto-panos-traffic", "paloalto-panos-traffic.samples.txt", "paloalto", "traffic", "firewall"),
        ("paloalto-panos-threat", "paloalto-panos-threat.samples.txt", "paloalto", "threat", "firewall"),
        ("paloalto-panos-system", "paloalto-panos-system.samples.txt", "paloalto", "system", "firewall"),
        ("sophos-firewall-kv", "sophos-firewall-kv.samples.txt", "sophos", "xg", "firewall"),
        ("mikrotik-routeros-firewall", "mikrotik-routeros-firewall.samples.txt", "mikrotik", "firewall", "firewall"),
        ("mikrotik-routeros-dhcp", "mikrotik-routeros-dhcp.samples.txt", "mikrotik", "dhcp", "dhcp"),
        ("mikrotik-routeros-auth", "mikrotik-routeros-auth.samples.txt", "mikrotik", "system", "authentication"),
        ("m365-entra-signinlogs", "m365-entra-signinlogs.jsonl", "azure", "signinlogs", "authentication"),
        ("m365-entra-auditlogs", "m365-entra-auditlogs.jsonl", "azure", "auditlogs", "audit"),
        ("m365-defender-alerts", "m365-defender-alerts.jsonl", "m365", "threat_detection", "antimalware"),

        // Wave 2 (11 packs across 6 vendor families)
        ("cisco-asa-connection", "cisco-asa-connection.samples.txt", "cisco", "asa", "firewall"),
        ("cisco-asa-deny", "cisco-asa-deny.samples.txt", "cisco", "asa", "firewall"),
        ("cisco-asa-auth", "cisco-asa-auth.samples.txt", "cisco", "asa", "authentication"),
        ("checkpoint-cef", "checkpoint-cef.samples.txt", "checkpoint", "firewall", "firewall"),
        ("checkpoint-syslog-kv", "checkpoint-syslog-kv.samples.txt", "checkpoint", "firewall", "firewall"),
        ("checkpoint-syslog-native", "checkpoint-syslog-native.samples.txt", "checkpoint", "firewall", "firewall"),
        ("huawei-usg-syslog", "huawei-usg-syslog.samples.txt", "huawei", "usg", "firewall"),
        ("crowdstrike-falcon-json", "crowdstrike-falcon-json.jsonl", "crowdstrike", "falcon", "edr"),
        ("sentinelone-cef", "sentinelone-cef.samples.txt", "sentinelone", "mgmt", "edr"),
        ("sentinelone-json", "sentinelone-json.jsonl", "sentinelone", "threats", "edr"),
        ("sangfor-ngaf-syslog", "sangfor-ngaf-syslog.samples.txt", "sangfor", "ngaf", "firewall"),
    ];

    private static DecoderPackStore CreateBuiltInStore()
    {
        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory);
        store.Reload();
        return store;
    }

    private static LogDecoderPipeline CreateBuiltInPipeline(out DecoderPackStore store)
    {
        store = CreateBuiltInStore();
        return LogDecoderPipeline.CreateDefault(store);
    }

    private static string[] ReadFixtureLines(string fixtureFile)
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "DecoderPacks", fixtureFile);
        Assert.True(File.Exists(path), $"Golden fixture file missing: {path}");
        string[] lines = File.ReadAllLines(path, Encoding.UTF8)
            .Select(l => l.Trim())
            .Where(l => !string.IsNullOrEmpty(l) && !l.StartsWith('#'))
            .ToArray();
        Assert.NotEmpty(lines);
        return lines;
    }

    // -------------------------------------------------------------------------
    // 1. Inventory, Clean Compilation, Exact LogSource & Cross-Pack Routing
    // -------------------------------------------------------------------------

    [Fact]
    public void BuiltInPacksDirectory_LoadsAllBuiltInPacks_WithZeroValidationErrors()
    {
        DecoderPackStore store = CreateBuiltInStore();
        DecoderPackSnapshot snap = store.CurrentSnapshot;

        Assert.Equal("loaded", snap.DirectoryStatus);
        Assert.Empty(snap.Errors);
        Assert.Equal(ExpectedBuiltInPackCount, snap.Packs.Count);

        var loadedIds = snap.Packs.Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var (packId, _, product, service, category) in PackExpectations)
        {
            Assert.Contains(packId, loadedIds);
            CompiledDecoderPack pack = snap.Packs.Single(p => p.Id == packId);
            Assert.Equal(product, pack.LogSource.Product);
            Assert.Equal(service, pack.LogSource.Service);
            Assert.Equal(category, pack.LogSource.Category);
        }
    }

    [Fact]
    public void Router_WithAllPacksLoaded_PicksExactPackAndExactLogSourceForEveryGoldenSample()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        foreach (var (packId, fixtureFile, product, service, category) in PackExpectations)
        {
            string[] lines = ReadFixtureLines(fixtureFile);
            for (int i = 0; i < lines.Length; i++)
            {
                DecodedLogResult res = pipeline.Decode(lines[i]);
                Assert.True(res.Success, $"Sample {fixtureFile}#{i + 1} failed to decode.");
                Assert.Equal($"Pack:{packId}", res.DecoderName);
                Assert.Equal(product, res.LogSourceProduct);
                Assert.Equal(service, res.LogSourceService);
                Assert.Equal(category, res.LogSourceCategory);

                TumLogEntry entry = res.ToTumLogEntry("sea-pack-test");
                Assert.NotNull(entry.Attributes);
                Assert.Equal(product, entry.Attributes![TumLogAttributes.LogSourceProduct]);
                Assert.Equal(service, entry.Attributes[TumLogAttributes.LogSourceService]);
                Assert.Equal(category, entry.Attributes[TumLogAttributes.LogSourceCategory]);
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Wave 1 Positive Field Extraction Verification
    // -------------------------------------------------------------------------

    [Fact]
    public void Wave1_FortiGate_ExtractsTrafficUtmAndVpnEventFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);
        string[] lines = ReadFixtureLines("fortigate-syslog.samples.txt");

        // Sample 1: Traffic forward accept (with nanosecond eventtime + <PRI>)
        DecodedLogResult traffic = pipeline.Decode(lines[0]);
        Assert.Equal("Pack:fortigate-syslog", traffic.DecoderName);
        Assert.Equal("FGT-BKK-01", traffic.Hostname);
        Assert.Equal("192.0.2.45", traffic.ClientIp);
        Assert.Equal("198.51.100.80", traffic.DestinationIp);
        Assert.Equal(54321, traffic.SourcePort);
        Assert.Equal(443, traffic.DestinationPort);
        Assert.Equal("HTTPS", traffic.Protocol);
        Assert.Equal("accept", traffic.Action);
        Assert.Equal("FIREWALL.ACTION.ALLOW", traffic.EventName);
        Assert.Equal(LogCategory.AuditTrail, traffic.Category);
        Assert.NotNull(traffic.TimestampUtc);
        Assert.Equal(2026, traffic.TimestampUtc!.Value.Year);
        Assert.Equal("LAN-to-WAN", traffic.ExtractedFields["rule_name"]);
        Assert.Equal("8420", traffic.ExtractedFields["BytesReceived"]);

        // Sample 2: UTM IPS critical drop
        DecodedLogResult utm = pipeline.Decode(lines[1]);
        Assert.Equal("Pack:fortigate-syslog", utm.DecoderName);
        Assert.Equal("203.0.113.77", utm.ClientIp);
        Assert.Equal("198.51.100.10", utm.DestinationIp);
        Assert.Equal("Critical", utm.Severity);
        Assert.Equal("dropped", utm.Action);
        Assert.Equal(LogCategory.SecurityThreat, utm.Category);
        Assert.Equal("WAN-to-DMZ", utm.ExtractedFields["rule_name"]);
        Assert.Contains("LOG4J", utm.EventName, StringComparison.OrdinalIgnoreCase);

        // Sample 3: SSL VPN event
        DecodedLogResult vpn = pipeline.Decode(lines[2]);
        Assert.Equal("Pack:fortigate-syslog", vpn.DecoderName);
        Assert.Equal("203.0.113.55", vpn.ClientIp);
        Assert.Equal("198.51.100.1", vpn.DestinationIp);
        Assert.Equal("somchai.k", vpn.UserId);
        Assert.Equal("tunnel-up", vpn.Action);
        Assert.Contains("SSL", vpn.EventName, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Wave1_PaloAltoPanOs_ExtractsTrafficThreatAndSystemFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        // Traffic (BSD syslog prefixed + raw CSV)
        string[] trafficLines = ReadFixtureLines("paloalto-panos-traffic.samples.txt");
        DecodedLogResult allow = pipeline.Decode(trafficLines[0]);
        Assert.Equal("Pack:paloalto-panos-traffic", allow.DecoderName);
        Assert.Equal("pa-bkk-01", allow.Hostname);
        Assert.Equal("192.0.2.10", allow.ClientIp);
        Assert.Equal("198.51.100.20", allow.DestinationIp);
        Assert.Equal(51234, allow.SourcePort);
        Assert.Equal(443, allow.DestinationPort);
        Assert.Equal("tcp", allow.Protocol);
        Assert.Equal(@"corp\somchai.k", allow.UserId);
        Assert.Equal("allow", allow.Action);
        Assert.Equal("FIREWALL.ACTION.ALLOW", allow.EventName);
        Assert.Equal("Allow-Web-Out", allow.ExtractedFields["rule_name"]);
        Assert.Equal("8400", allow.ExtractedFields["BytesReceived"]);
        Assert.NotNull(allow.TimestampUtc);

        DecodedLogResult deny = pipeline.Decode(trafficLines[1]);
        Assert.Equal("Pack:paloalto-panos-traffic", deny.DecoderName);
        Assert.Equal("203.0.113.88", deny.ClientIp);
        Assert.Equal(3389, deny.DestinationPort);
        Assert.Equal("deny", deny.Action);
        Assert.Equal("FIREWALL.ACTION.BLOCK", deny.EventName);
        Assert.Equal(LogCategory.SecurityThreat, deny.Category);

        // Threat
        string[] threatLines = ReadFixtureLines("paloalto-panos-threat.samples.txt");
        DecodedLogResult threat = pipeline.Decode(threatLines[0]);
        Assert.Equal("Pack:paloalto-panos-threat", threat.DecoderName);
        Assert.Equal("pa-bkk-01", threat.Hostname);
        Assert.Equal("203.0.113.77", threat.ClientIp);
        Assert.Equal("198.51.100.30", threat.DestinationIp);
        Assert.Equal(43210, threat.SourcePort);
        Assert.Equal(80, threat.DestinationPort);
        Assert.Equal("reset-both", threat.Action);
        Assert.Equal("Error", threat.Severity);
        Assert.Equal(LogCategory.SecurityThreat, threat.Category);
        Assert.Equal("DMZ-Web-IPS", threat.ExtractedFields["rule_name"]);
        Assert.Contains("SQL", threat.EventName, StringComparison.OrdinalIgnoreCase);

        // System
        string[] sysLines = ReadFixtureLines("paloalto-panos-system.samples.txt");
        DecodedLogResult sys = pipeline.Decode(sysLines[0]);
        Assert.Equal("Pack:paloalto-panos-system", sys.DecoderName);
        Assert.Equal("pa-bkk-01", sys.Hostname);
        Assert.Equal("authd", sys.ApplicationName);
        Assert.Equal("Error", sys.Severity);
        Assert.Contains("AUTH", sys.EventName, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("soc.admin", sys.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Wave1_SophosFirewall_ExtractsAllowAndIpsDropFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);
        string[] lines = ReadFixtureLines("sophos-firewall-kv.samples.txt");

        DecodedLogResult allow = pipeline.Decode(lines[0]);
        Assert.Equal("Pack:sophos-firewall-kv", allow.DecoderName);
        Assert.Equal("SFW-BKK-01", allow.Hostname);
        Assert.Equal("192.0.2.30", allow.ClientIp);
        Assert.Equal("198.51.100.40", allow.DestinationIp);
        Assert.Equal(51234, allow.SourcePort);
        Assert.Equal(443, allow.DestinationPort);
        Assert.Equal("TCP", allow.Protocol);
        Assert.Equal("nattapong@example.com", allow.UserId);
        Assert.Equal("Allowed", allow.Action);
        Assert.Equal("LAN-to-WAN", allow.ExtractedFields["rule_name"]);
        Assert.NotNull(allow.TimestampUtc);

        DecodedLogResult ips = pipeline.Decode(lines[1]);
        Assert.Equal("Pack:sophos-firewall-kv", ips.DecoderName);
        Assert.Equal("203.0.113.66", ips.ClientIp);
        Assert.Equal("198.51.100.15", ips.DestinationIp);
        Assert.Equal(445, ips.DestinationPort);
        Assert.Equal("drop", ips.Action);
        Assert.Equal("Error", ips.Severity);
        Assert.Equal(LogCategory.SecurityThreat, ips.Category);
        Assert.Equal("WAN-IPS", ips.ExtractedFields["rule_name"]);
    }

    [Fact]
    public void Wave1_MikroTikRouterOs_ExtractsFirewallDhcpAndAuthVpnFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        // Firewall
        string[] fwLines = ReadFixtureLines("mikrotik-routeros-firewall.samples.txt");
        DecodedLogResult tcpDrop = pipeline.Decode(fwLines[0]);
        Assert.Equal("Pack:mikrotik-routeros-firewall", tcpDrop.DecoderName);
        Assert.Equal("mt-edge01", tcpDrop.Hostname);
        Assert.Equal("203.0.113.99", tcpDrop.ClientIp);
        Assert.Equal("192.0.2.15", tcpDrop.DestinationIp);
        Assert.Equal(54321, tcpDrop.SourcePort);
        Assert.Equal(22, tcpDrop.DestinationPort);
        Assert.Equal("TCP", tcpDrop.Protocol);
        Assert.Equal("DROP-WAN", tcpDrop.ExtractedFields["rule_name"]);
        Assert.Equal("forward", tcpDrop.ExtractedFields["chain"]);

        DecodedLogResult icmp = pipeline.Decode(fwLines[1]);
        Assert.Equal("Pack:mikrotik-routeros-firewall", icmp.DecoderName);
        Assert.Equal("ICMP", icmp.Protocol);
        Assert.Equal("203.0.113.100", icmp.ClientIp);
        Assert.Equal("192.0.2.1", icmp.DestinationIp);
        Assert.Equal("Warning", icmp.Severity);
        Assert.Null(icmp.SourcePort);
        Assert.Null(icmp.DestinationPort);

        // DHCP
        string[] dhcpLines = ReadFixtureLines("mikrotik-routeros-dhcp.samples.txt");
        DecodedLogResult leased = pipeline.Decode(dhcpLines[0]);
        Assert.Equal("Pack:mikrotik-routeros-dhcp", leased.DecoderName);
        Assert.Equal("mt-edge01", leased.Hostname);
        Assert.Equal("192.0.2.110", leased.ClientIp);
        Assert.Equal("assigned", leased.Action);
        Assert.Equal("00:00:5E:00:53:10", leased.ExtractedFields["client_mac"]);
        Assert.Equal("laptop-bkk-01", leased.ExtractedFields["client_hostname"]);

        DecodedLogResult deassigned = pipeline.Decode(dhcpLines[1]);
        Assert.Equal("deassigned", deassigned.Action);
        Assert.Equal("Warning", deassigned.Severity);

        // Auth & VPN
        string[] authLines = ReadFixtureLines("mikrotik-routeros-auth.samples.txt");
        DecodedLogResult loginOk = pipeline.Decode(authLines[0]);
        Assert.Equal("Pack:mikrotik-routeros-auth", loginOk.DecoderName);
        Assert.Equal("mt-edge01", loginOk.Hostname);
        Assert.Equal("netadmin", loginOk.UserId);
        Assert.Equal("192.0.2.20", loginOk.ClientIp);
        Assert.Equal("winbox", loginOk.Protocol);
        Assert.Equal("logged in", loginOk.Action);
        Assert.Equal("Information", loginOk.Severity);

        DecodedLogResult loginFail = pipeline.Decode(authLines[1]);
        Assert.Equal("admin", loginFail.UserId);
        Assert.Equal("203.0.113.88", loginFail.ClientIp);
        Assert.Equal("ssh", loginFail.Protocol);
        Assert.Equal("login failure", loginFail.Action);
        Assert.Equal("Error", loginFail.Severity);
        Assert.Equal(LogCategory.SecurityThreat, loginFail.Category);

        DecodedLogResult vpnLogin = pipeline.Decode(authLines[2]);
        Assert.Equal("somchai.k", vpnLogin.UserId);
        Assert.Equal("203.0.113.44", vpnLogin.ClientIp);
        Assert.Equal("192.0.2.200", vpnLogin.DestinationIp);

        DecodedLogResult ovpnFail = pipeline.Decode(authLines[3]);
        Assert.Equal("badactor", ovpnFail.UserId);
        Assert.Equal("203.0.113.77", ovpnFail.ClientIp);
        Assert.Equal("authentication failed", ovpnFail.Action);
        Assert.Equal("Error", ovpnFail.Severity);
    }

    [Fact]
    public void Wave1_Microsoft365AndEntraId_ExtractsSignInAuditAndDefenderAlertFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        // Entra SignInLogs
        string[] signInLines = ReadFixtureLines("m365-entra-signinlogs.jsonl");
        DecodedLogResult signInFail = pipeline.Decode(signInLines[0]);
        Assert.Equal("Pack:m365-entra-signinlogs", signInFail.DecoderName);
        Assert.Equal("203.0.113.55", signInFail.ClientIp);
        Assert.Equal("somchai.k@example.com", signInFail.UserId);
        Assert.Equal("WKST-BKK-07", signInFail.Hostname);
        Assert.Equal("Microsoft 365 Exchange Online", signInFail.ApplicationName);
        Assert.Equal("50126", signInFail.Action);
        Assert.Equal("Error", signInFail.Severity);
        Assert.Equal("Require-MFA-All-Users", signInFail.ExtractedFields["rule_name"]);
        Assert.Equal("50126", signInFail.ExtractedFields["error_code"]);

        DecodedLogResult nonInteractive = pipeline.Decode(signInLines[1]);
        Assert.Equal("Pack:m365-entra-signinlogs", nonInteractive.DecoderName);
        Assert.Equal("arisa.t@example.com", nonInteractive.UserId);
        Assert.Equal("192.0.2.40", nonInteractive.ClientIp);
        Assert.Equal("LAPTOP-BKK-02", nonInteractive.Hostname);

        // Entra AuditLogs
        string[] auditLines = ReadFixtureLines("m365-entra-auditlogs.jsonl");
        DecodedLogResult audit = pipeline.Decode(auditLines[0]);
        Assert.Equal("Pack:m365-entra-auditlogs", audit.DecoderName);
        Assert.Equal("192.0.2.10", audit.ClientIp);
        Assert.Equal("soc.admin@example.com", audit.UserId);
        Assert.Equal("Core Directory", audit.ApplicationName);
        Assert.Equal("success", audit.Action);
        Assert.Equal("Global Administrator", audit.ExtractedFields["target_resource"]);
        Assert.Equal("nattapong.p@example.com", audit.ExtractedFields["target_user"]);

        // Defender Alerts
        string[] defenderLines = ReadFixtureLines("m365-defender-alerts.jsonl");
        DecodedLogResult alert = pipeline.Decode(defenderLines[0]);
        Assert.Equal("Pack:m365-defender-alerts", alert.DecoderName);
        Assert.Equal("WKST-BKK-04", alert.Hostname);
        Assert.Equal("192.0.2.45", alert.ClientIp);
        Assert.Equal("somchai.k", alert.UserId);
        Assert.Equal("Error", alert.Severity);
        Assert.Equal(LogCategory.SecurityThreat, alert.Category);
        Assert.Equal("T1059.001", alert.ExtractedFields["mitre_technique"]);
        Assert.Equal("MDE-PS-001", alert.ExtractedFields["rule_name"]);
    }

    // -------------------------------------------------------------------------
    // 3. Wave 2 Positive Field Extraction Verification
    // -------------------------------------------------------------------------

    [Fact]
    public void Wave2_CiscoAsaAndFtd_ExtractsConnectionDenyAndAuthFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        // Connections (302013, 302014, RFC 5424 FTD 302015)
        string[] connLines = ReadFixtureLines("cisco-asa-connection.samples.txt");
        DecodedLogResult built = pipeline.Decode(connLines[0]);
        Assert.Equal("Pack:cisco-asa-connection", built.DecoderName);
        Assert.Equal("asa-bkk-01", built.Hostname);
        // Outbound build: the initiator is the "to" (inside) endpoint.
        Assert.Equal("192.0.2.15", built.ClientIp);
        Assert.Equal("198.51.100.20", built.DestinationIp);
        Assert.Equal(54321, built.SourcePort);
        Assert.Equal(443, built.DestinationPort);
        Assert.Equal("TCP", built.Protocol);
        Assert.Equal("Built", built.Action);
        Assert.Equal("302013", built.ExtractedFields["cisco_message_id"]);

        DecodedLogResult teardown = pipeline.Decode(connLines[1]);
        Assert.Equal("Teardown", teardown.Action);
        Assert.Equal("302014", teardown.ExtractedFields["cisco_message_id"]);
        Assert.Equal("4096", teardown.ExtractedFields["BytesReceived"]);

        DecodedLogResult ftdUdp = pipeline.Decode(connLines[2]);
        Assert.Equal("Pack:cisco-asa-connection", ftdUdp.DecoderName);
        Assert.Equal("ftd-bkk-02", ftdUdp.Hostname);
        Assert.Equal("UDP", ftdUdp.Protocol);
        Assert.Equal("203.0.113.50", ftdUdp.ClientIp);
        Assert.Equal(53, ftdUdp.DestinationPort);
        Assert.Contains("SyslogRfcDecoder", ftdUdp.AppliedDecoders);

        // Deny (106023, 106100, 106001, FTD 106015)
        string[] denyLines = ReadFixtureLines("cisco-asa-deny.samples.txt");
        DecodedLogResult d106023 = pipeline.Decode(denyLines[0]);
        Assert.Equal("Pack:cisco-asa-deny", d106023.DecoderName);
        Assert.Equal("asa-bkk-01", d106023.Hostname);
        Assert.Equal("203.0.113.77", d106023.ClientIp);
        Assert.Equal("192.0.2.80", d106023.DestinationIp);
        Assert.Equal(48210, d106023.SourcePort);
        Assert.Equal(22, d106023.DestinationPort);
        Assert.Equal("tcp", d106023.Protocol);
        Assert.Equal("Deny", d106023.Action);
        Assert.Equal("FIREWALL.ACTION.BLOCK", d106023.EventName);
        Assert.Equal(LogCategory.SecurityThreat, d106023.Category);
        Assert.Equal("outside_access_in", d106023.ExtractedFields["rule_name"]);

        DecodedLogResult d106100 = pipeline.Decode(denyLines[1]);
        Assert.Equal("outside_access_in", d106100.ExtractedFields["rule_name"]);
        Assert.Equal(445, d106100.DestinationPort);
        Assert.Equal("denied", d106100.Action);

        DecodedLogResult d106001 = pipeline.Decode(denyLines[2]);
        Assert.Equal("203.0.113.99", d106001.ClientIp);
        Assert.Equal(22, d106001.DestinationPort);
        Assert.Equal("106001", d106001.ExtractedFields["cisco_message_id"]);

        DecodedLogResult d106015 = pipeline.Decode(denyLines[3]);
        Assert.Equal("ftd-bkk-02", d106015.Hostname);
        Assert.Equal(443, d106015.DestinationPort);
        Assert.Equal("106015", d106015.ExtractedFields["cisco_message_id"]);

        // Auth (113004, 113005, 113019, 605004, 605005)
        string[] authLines = ReadFixtureLines("cisco-asa-auth.samples.txt");
        DecodedLogResult aaaOk = pipeline.Decode(authLines[0]);
        Assert.Equal("Pack:cisco-asa-auth", aaaOk.DecoderName);
        Assert.Equal("somchai.k", aaaOk.UserId);
        Assert.Equal("192.0.2.5", aaaOk.DestinationIp);
        Assert.Equal("Successful", aaaOk.Action);

        DecodedLogResult aaaFail = pipeline.Decode(authLines[1]);
        Assert.Equal("badactor", aaaFail.UserId);
        Assert.Equal("203.0.113.88", aaaFail.ClientIp);
        Assert.Equal("Rejected", aaaFail.Action);
        Assert.Equal("AUTHENTICATION.ACTION.BLOCK", aaaFail.EventName);
        Assert.Equal(LogCategory.SecurityThreat, aaaFail.Category);

        DecodedLogResult vpnDisc = pipeline.Decode(authLines[2]);
        Assert.Equal("somchai.k", vpnDisc.UserId);
        Assert.Equal("203.0.113.44", vpnDisc.ClientIp);
        Assert.Equal("CorpVPN", vpnDisc.ExtractedFields["vpn_group"]);
        Assert.Equal("512000", vpnDisc.ExtractedFields["BytesReceived"]);

        DecodedLogResult loginDeny = pipeline.Decode(authLines[3]);
        Assert.Equal("admin", loginDeny.UserId);
        Assert.Equal("203.0.113.88", loginDeny.ClientIp);
        Assert.Equal(52110, loginDeny.SourcePort);
        Assert.Equal("denied", loginDeny.Action);
        Assert.Equal(LogCategory.SecurityThreat, loginDeny.Category);

        DecodedLogResult loginPermit = pipeline.Decode(authLines[4]);
        Assert.Equal("netadmin", loginPermit.UserId);
        Assert.Equal("permitted", loginPermit.Action);
        Assert.Equal("AUTHENTICATION.ACTION.ALLOW", loginPermit.EventName);
    }

    [Fact]
    public void Wave2_CheckPoint_ExtractsCefAndSyslogKvFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        // Check Point CEF
        string[] cefLines = ReadFixtureLines("checkpoint-cef.samples.txt");
        DecodedLogResult cefAccept = pipeline.Decode(cefLines[0]);
        Assert.Equal("Pack:checkpoint-cef", cefAccept.DecoderName);
        Assert.Equal("cp-gw-bkk-01", cefAccept.Hostname);
        Assert.Equal("192.0.2.25", cefAccept.ClientIp);
        Assert.Equal("198.51.100.80", cefAccept.DestinationIp);
        Assert.Equal(52340, cefAccept.SourcePort);
        Assert.Equal(443, cefAccept.DestinationPort);
        Assert.Equal("TCP", cefAccept.Protocol);
        Assert.Equal("somchai.k", cefAccept.UserId);
        Assert.Equal("Accept", cefAccept.Action);
        Assert.Equal("Allow_Web_Out", cefAccept.ExtractedFields["rule_name"]);

        DecodedLogResult cefIps = pipeline.Decode(cefLines[1]);
        Assert.Equal("Pack:checkpoint-cef", cefIps.DecoderName);
        Assert.Contains("SyslogRfcDecoder", cefIps.AppliedDecoders);
        Assert.Equal("203.0.113.77", cefIps.ClientIp);
        Assert.Equal("Prevent", cefIps.Action);
        Assert.Equal("Error", cefIps.Severity);
        Assert.Equal(LogCategory.SecurityThreat, cefIps.Category);
        Assert.Equal("IPS_Strict", cefIps.ExtractedFields["rule_name"]);

        // Check Point Syslog KV
        string[] kvLines = ReadFixtureLines("checkpoint-syslog-kv.samples.txt");
        DecodedLogResult kvDrop = pipeline.Decode(kvLines[0]);
        Assert.Equal("Pack:checkpoint-syslog-kv", kvDrop.DecoderName);
        Assert.Equal("cp-gw-bkk-01", kvDrop.Hostname);
        Assert.Equal("203.0.113.88", kvDrop.ClientIp);
        Assert.Equal("198.51.100.10", kvDrop.DestinationIp);
        Assert.Equal(55123, kvDrop.SourcePort);
        Assert.Equal(3389, kvDrop.DestinationPort);
        Assert.Equal("TCP", kvDrop.Protocol);
        Assert.Equal("badactor", kvDrop.UserId);
        Assert.Equal("Drop", kvDrop.Action);
        Assert.Equal("Error", kvDrop.Severity);
        Assert.Equal("Block_Inbound_RDP", kvDrop.ExtractedFields["rule_name"]);
        Assert.NotNull(kvDrop.TimestampUtc);

        DecodedLogResult kvAccept = pipeline.Decode(kvLines[1]);
        Assert.Equal("Pack:checkpoint-syslog-kv", kvAccept.DecoderName);
        Assert.Equal("arisa.t", kvAccept.UserId);
        Assert.Equal("Accept", kvAccept.Action);
        Assert.Equal("FIREWALL.ACTION.ALLOW", kvAccept.EventName);
    }

    [Fact]
    public void Wave2_HuaweiUsgAndSangforNgaf_ExtractFirewallAndIpsFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        // Huawei USG
        string[] hwLines = ReadFixtureLines("huawei-usg-syslog.samples.txt");
        DecodedLogResult hwPermit = pipeline.Decode(hwLines[0]);
        Assert.Equal("Pack:huawei-usg-syslog", hwPermit.DecoderName);
        Assert.Equal("USG6600-BKK", hwPermit.Hostname);
        Assert.Equal("192.0.2.30", hwPermit.ClientIp);
        Assert.Equal("198.51.100.80", hwPermit.DestinationIp);
        Assert.Equal(54120, hwPermit.SourcePort);
        Assert.Equal(443, hwPermit.DestinationPort);
        Assert.Equal("TCP", hwPermit.Protocol);
        Assert.Equal("somchai.k", hwPermit.UserId);
        Assert.Equal("permit", hwPermit.Action);
        Assert.Equal("Allow_Outbound", hwPermit.ExtractedFields["rule_name"]);

        DecodedLogResult hwIps = pipeline.Decode(hwLines[1]);
        Assert.Equal("Pack:huawei-usg-syslog", hwIps.DecoderName);
        Assert.Equal("USG6600-BKK", hwIps.Hostname);
        Assert.Equal("203.0.113.77", hwIps.ClientIp);
        Assert.Equal("198.51.100.10", hwIps.DestinationIp);
        Assert.Equal("block", hwIps.Action);
        Assert.Equal("Error", hwIps.Severity);
        Assert.Equal(LogCategory.SecurityThreat, hwIps.Category);
        Assert.Equal("DMZ_IPS_Policy", hwIps.ExtractedFields["rule_name"]);

        // Sangfor NGAF
        string[] sfLines = ReadFixtureLines("sangfor-ngaf-syslog.samples.txt");
        DecodedLogResult sfFw = pipeline.Decode(sfLines[0]);
        Assert.Equal("Pack:sangfor-ngaf-syslog", sfFw.DecoderName);
        Assert.Equal("NGAF-BKK-01", sfFw.Hostname);
        Assert.Equal("203.0.113.91", sfFw.ClientIp);
        Assert.Equal("198.51.100.25", sfFw.DestinationIp);
        Assert.Equal(52311, sfFw.SourcePort);
        Assert.Equal(443, sfFw.DestinationPort);
        Assert.Equal("TCP", sfFw.Protocol);
        Assert.Equal("deny", sfFw.Action);
        Assert.Equal("Error", sfFw.Severity);
        Assert.Equal("WAN_Deny_Scanner", sfFw.ExtractedFields["rule_name"]);

        DecodedLogResult sfIps = pipeline.Decode(sfLines[1]);
        Assert.Equal("Pack:sangfor-ngaf-syslog", sfIps.DecoderName);
        Assert.Equal("Critical", sfIps.Severity);
        Assert.Equal("block", sfIps.Action);
        Assert.Equal(LogCategory.SecurityThreat, sfIps.Category);
        Assert.Equal("WAF_Strict_Policy", sfIps.ExtractedFields["rule_name"]);
    }

    [Fact]
    public void Wave2_CrowdStrikeFalconAndSentinelOne_ExtractEdrDetectionFields()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        // CrowdStrike Falcon JSON
        string[] csLines = ReadFixtureLines("crowdstrike-falcon-json.jsonl");
        DecodedLogResult csDetect = pipeline.Decode(csLines[0]);
        Assert.Equal("Pack:crowdstrike-falcon-json", csDetect.DecoderName);
        Assert.Equal("WKST-BKK-09", csDetect.Hostname);
        Assert.Equal("192.0.2.45", csDetect.ClientIp);
        Assert.Equal("somchai.k", csDetect.UserId);
        Assert.Equal("powershell.exe", csDetect.ApplicationName);
        Assert.Equal("Error", csDetect.Severity);
        Assert.Equal(LogCategory.SecurityThreat, csDetect.Category);
        Assert.Equal("T1059.001", csDetect.ExtractedFields["mitre_technique"]);
        Assert.Equal("Execution", csDetect.ExtractedFields["mitre_tactic"]);
        Assert.NotNull(csDetect.TimestampUtc);

        DecodedLogResult csEpp = pipeline.Decode(csLines[1]);
        Assert.Equal("Pack:crowdstrike-falcon-json", csEpp.DecoderName);
        Assert.Equal("SRV-BKK-12", csEpp.Hostname);
        Assert.Equal("192.0.2.50", csEpp.ClientIp);
        Assert.Equal("203.0.113.77", csEpp.DestinationIp);
        Assert.Equal(51200, csEpp.SourcePort);
        Assert.Equal(443, csEpp.DestinationPort);
        Assert.Equal("Critical", csEpp.Severity);
        Assert.Equal("T1003.001", csEpp.ExtractedFields["mitre_technique"]);

        // SentinelOne CEF
        string[] s1CefLines = ReadFixtureLines("sentinelone-cef.samples.txt");
        DecodedLogResult s1Raw = pipeline.Decode(s1CefLines[0]);
        Assert.Equal("Pack:sentinelone-cef", s1Raw.DecoderName);
        Assert.Equal("wkst-s1-02", s1Raw.Hostname);
        Assert.Equal("192.0.2.60", s1Raw.ClientIp);
        Assert.Equal("198.51.100.90", s1Raw.DestinationIp);
        Assert.Equal(51200, s1Raw.SourcePort);
        Assert.Equal(443, s1Raw.DestinationPort);
        Assert.Equal("nattapong.p", s1Raw.UserId);
        Assert.Equal("kill", s1Raw.Action);
        Assert.Equal("Critical", s1Raw.Severity);
        Assert.Equal(LogCategory.SecurityThreat, s1Raw.Category);
        Assert.Equal("Ransomware", s1Raw.ExtractedFields["classification"]);

        DecodedLogResult s1Syslog = pipeline.Decode(s1CefLines[1]);
        Assert.Equal("Pack:sentinelone-cef", s1Syslog.DecoderName);
        Assert.Contains("SyslogRfcDecoder", s1Syslog.AppliedDecoders);
        Assert.Equal("arisa.t", s1Syslog.UserId);
        Assert.Equal("quarantine", s1Syslog.Action);
        Assert.Equal("Error", s1Syslog.Severity);

        // SentinelOne JSON
        string[] s1JsonLines = ReadFixtureLines("sentinelone-json.jsonl");
        DecodedLogResult s1Json = pipeline.Decode(s1JsonLines[0]);
        Assert.Equal("Pack:sentinelone-json", s1Json.DecoderName);
        Assert.Equal("WKST-S1-05", s1Json.Hostname);
        Assert.Equal("192.0.2.65", s1Json.ClientIp);
        Assert.Equal("arisa.t", s1Json.UserId);
        Assert.Equal("cmd.exe", s1Json.ApplicationName);
        Assert.Equal("kill", s1Json.Action);
        Assert.Equal("Error", s1Json.Severity);
        Assert.Equal(LogCategory.SecurityThreat, s1Json.Category);
        Assert.Equal("On-Write DFI", s1Json.ExtractedFields["rule_name"]);
        Assert.Equal("Ransomware", s1Json.ExtractedFields["classification"]);
        Assert.NotNull(s1Json.TimestampUtc);
    }

    // -------------------------------------------------------------------------
    // 4. Negative, Malformed, Wrong-Vendor, Bad-Encoding & NonBacktracking Tests
    // -------------------------------------------------------------------------

    [Fact]
    public void EveryPack_RejectsTruncatedLines_WrongVendorLines_AndBadEncoding()
    {
        DecoderPackStore store = CreateBuiltInStore();
        IReadOnlyList<CompiledDecoderPack> packs = store.CurrentSnapshot.Packs;
        Assert.Equal(ExpectedBuiltInPackCount, packs.Count);

        const string wrongVendorGenericLine = "2026-04-15T10:00:00Z generic-app INFO request completed status=200";
        string oversized = new('A', LogDecoderPipeline.MaxRawLogLength + 64);

        var malformedByPack = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["fortigate-syslog"] = "<189>devname=\"FGT-BKK-01\" logid=\"unterminated",
            ["paloalto-panos-traffic"] = "1,2026/04/15 10:00:00,001801000001,TRAFFIC,end,truncated",
            ["paloalto-panos-threat"] = "1,2026/04/15 10:02:00,001801000001,THREAT,vulnerability,truncated",
            ["paloalto-panos-system"] = "1,2026/04/15 10:03:00,001801000001,SYSTEM,auth",
            ["sophos-firewall-kv"] = "device_name=\"SFW\" log_component=\"unterminated",
            ["mikrotik-routeros-firewall"] = "firewall,info forward: in:ether1 proto TCP truncated",
            ["mikrotik-routeros-dhcp"] = "dhcp,info dhcp-lan assigned",
            ["mikrotik-routeros-auth"] = "system,info,account user truncated",
            ["m365-entra-signinlogs"] = "{\"category\":\"SignInLogs\",\"properties\":{\"ipAddress\":\"192.0.2.1\"",
            ["m365-entra-auditlogs"] = "{\"category\":\"AuditLogs\",\"properties\":",
            ["m365-defender-alerts"] = "{\"serviceSource\":\"microsoftDefenderForEndpoint\",\"severity\":\"high\"",
            ["cisco-asa-connection"] = "%ASA-6-302013: Built outbound TCP truncated",
            ["cisco-asa-deny"] = "%ASA-4-106023: Deny tcp src truncated",
            ["cisco-asa-auth"] = "%ASA-6-113004: AAA user truncated",
            ["checkpoint-cef"] = "CEF:0|Check Point|VPN-1|only-four-fields",
            ["checkpoint-syslog-kv"] = "CheckPoint: product=\"VPN-1 & FireWall-1\" src=\"unterminated",
            ["checkpoint-syslog-native"] = "[product:\"VPN-1 & FireWall-1\"; src:\"unterminated",
            ["huawei-usg-syslog"] = "%%01POLICY/6/POLICYPERMIT(l): policy=\"unterminated",
            ["crowdstrike-falcon-json"] = "{\"metadata\":{\"eventType\":\"DetectionSummaryEvent\"},\"event\":{",
            ["sentinelone-cef"] = "CEF:0|SentinelOne|Mgmt|truncated",
            ["sentinelone-json"] = "{\"threatInfo\":{\"threatName\":\"x\"},\"agentRealtimeInfo\":{",
            ["sangfor-ngaf-syslog"] = "sangfor: dev_name=\"NGAF-BKK-01\" msg=\"unterminated",
            ["suricata-eve-alert-info-not-suspicious"] = "{\"event_type\":\"alert\",\"alert\":{\"category\":\"Not Suspicious Traffic\",\"severity\":",
            ["suricata-eve-alert-info-protocol-decode"] = "{\"event_type\":\"alert\",\"alert\":{\"category\":\"Generic Protocol Command Decode\",\"severity\":",
            ["suricata-eve-alert-info-unknown"] = "{\"event_type\":\"alert\",\"alert\":{\"category\":\"Unknown Traffic\",\"severity\":",
            ["suricata-eve-alert-info-misc"] = "{\"event_type\":\"alert\",\"alert\":{\"category\":\"Misc activity\",\"severity\":",
            ["suricata-eve-alert-high"] = "{\"event_type\":\"alert\",\"alert\":{\"severity\":1",
            ["suricata-eve-alert-low"] = "{\"event_type\":\"alert\",\"alert\":{\"severity\":3",
            ["suricata-eve-alert"] = "{\"event_type\":\"alert\",\"src_ip\":",
            ["suricata-eve-dns"] = "{\"event_type\":\"dns\",\"dns\":{",
            ["suricata-eve-http"] = "{\"event_type\":\"http\",\"http\":{",
            ["suricata-eve-tls"] = "{\"event_type\":\"tls\",\"tls\":{",
            ["suricata-eve-flow"] = "{\"event_type\":\"flow\",\"flow\":{",
        };

        Assert.Equal(ExpectedBuiltInPackCount, malformedByPack.Count);

        foreach (CompiledDecoderPack pack in packs)
        {
            // 1. Wrong vendor line must not pre-match this pack
            Assert.False(pack.MatchesPreCondition(wrongVendorGenericLine.AsSpan()),
                $"Pack '{pack.Id}' unexpectedly pre-matched an unrelated generic log line.");

            // 2. Truncated / malformed line must fail closed in TryDecode
            string malformed = malformedByPack[pack.Id];
            Assert.False(pack.TryDecode(malformed, out _),
                $"Pack '{pack.Id}' unexpectedly decoded malformed/truncated line: {malformed}");

            // 3. Oversized line (>32 KB) must fail closed
            Assert.False(pack.TryDecode(oversized, out _),
                $"Pack '{pack.Id}' unexpectedly accepted oversized input.");

            // 4. JSON packs fail closed on raw lone UTF-16 surrogates (invalid encoding)
            if (pack.PrimitiveKind == DecoderPackPrimitive.Json)
            {
                string badSurrogateJson = $"{{\"marker\":{pack.Literals[0]},\"bad\":\"\uD800\"}}";
                Assert.False(pack.TryDecode(badSurrogateJson, out _),
                    $"JSON pack '{pack.Id}' unexpectedly accepted a lone UTF-16 surrogate.");
            }
        }
    }

    [Fact]
    public void EveryGoldenSample_IsDecodedByItsOwnPackOnly()
    {
        DecoderPackStore store = CreateBuiltInStore();

        foreach (var (packId, fixtureFile, _, _, _) in PackExpectations)
        {
            foreach (string line in ReadFixtureLines(fixtureFile))
            {
                foreach (CompiledDecoderPack other in store.CurrentSnapshot.Packs.Where(p => p.Id != packId))
                {
                    Assert.False(other.MatchesPreCondition(line.AsSpan()) && other.TryDecode(line, out _),
                        $"Pack '{other.Id}' also claimed a sample from {fixtureFile}.");
                }
            }
        }
    }

    [Theory]
    [InlineData("����")]
    [InlineData("  binary")]
    [InlineData("{�:�}")]
    public void EveryPack_RejectsUndecodableBytes(string garbage)
    {
        DecoderPackStore store = CreateBuiltInStore();

        Assert.All(store.CurrentSnapshot.Packs, pack => Assert.False(pack.TryDecode(garbage, out _), pack.Id));
    }

    [Fact]
    public void SangforPack_DoesNotClaimOtherLinesThatMerelyMentionNgaf()
    {
        LogDecoderPipeline pipeline = CreateBuiltInPipeline(out _);

        DecodedLogResult res = pipeline.Decode("host=ngaf-lookalike src_ip=192.0.2.1 dst_ip=198.51.100.1 action=allow");

        Assert.NotEqual("Pack:sangfor-ngaf-syslog", res.DecoderName);
    }

    [Fact]
    public void AllBuiltInRegexPacks_StayLinearTimeWithinNonBacktrackingEngine()
    {
        DecoderPackStore store = CreateBuiltInStore();
        CompiledDecoderPack[] regexPacks = store.CurrentSnapshot.Packs
            .Where(p => p.PrimitiveKind == DecoderPackPrimitive.Regex)
            .ToArray();

        // 3 MikroTik + 3 Cisco ASA/FTD = 6 regex packs
        Assert.Equal(6, regexPacks.Length);

        foreach (CompiledDecoderPack pack in regexPacks)
        {
            // Construct a 16 KB adversarial near-miss payload starting with the pack's own literal
            string adversarial = $"{pack.Literals[0]} " + new string('a', 16_000) + " : 192.0.2.1 -> !!!";
            var sw = Stopwatch.StartNew();
            bool decoded = pack.TryDecode(adversarial, out _);
            sw.Stop();

            Assert.False(decoded, $"Regex pack '{pack.Id}' unexpectedly matched adversarial junk.");
            Assert.True(sw.ElapsedMilliseconds < 250,
                $"Regex pack '{pack.Id}' took {sw.ElapsedMilliseconds}ms on 16 KB adversarial input (expected linear NonBacktracking time).");
        }
    }

    // -------------------------------------------------------------------------
    // 5. Generic Engine Enhancements (Nanosecond Epoch, <PRI> KV, JSON Arrays)
    // -------------------------------------------------------------------------

    [Fact]
    public void GenericEngineEnhancements_CoverNanosecondEpoch_LeadingPriKv_AndBoundedJsonArrayPaths()
    {
        // A. Nanosecond epoch timestamp + leading <PRI> KV stripping
        const string kvPackYaml = """
            id: test-kv-pri-nano
            version: "1.0.0"
            vendor: Test
            logsource:
              product: testvendor
              service: fw
              category: firewall
            match:
              literals:
                - "dev="
            parse:
              primitive: kv
            mappings:
              timestamp: eventtime
              hostname: dev
              client_ip: src
            """;

        Assert.True(CompiledDecoderPack.TryCompile(kvPackYaml, "kv.yml", out CompiledDecoderPack? kvPack, out var kvErrs),
            string.Join("; ", kvErrs.Select(e => e.Message)));

        // Valid 3-digit <PRI> attached directly to first key + 19-digit nanosecond epoch
        Assert.True(kvPack!.TryDecode("<189>dev=fw-01 eventtime=1776247215123456789 src=192.0.2.1", out DecodedLogResult? kvRes));
        Assert.Equal("fw-01", kvRes!.Hostname);
        Assert.Equal("192.0.2.1", kvRes.ClientIp);
        Assert.Equal(DateTimeOffset.FromUnixTimeMilliseconds(1776247215123L), kvRes.TimestampUtc);

        // 4-digit <1890> is NOT stripped (invalid RFC PRI), so first malformed key is skipped safely while remaining pairs parse
        Assert.True(kvPack.TryDecode("<1890>bad=1 dev=fw-02 src=192.0.2.2", out DecodedLogResult? kvRes2));
        Assert.Equal("fw-02", kvRes2!.Hostname);
        Assert.False(kvRes2.ExtractedFields.ContainsKey("bad"));

        // B. Bounded JSON array traversal (valid index, out-of-bounds index, >=64 cap)
        const string jsonPackYaml = """
            id: test-json-array
            version: "1.0.0"
            vendor: Test
            logsource:
              product: testvendor
              service: edr
              category: edr
            match:
              literals:
                - "\"items\""
            parse:
              primitive: json
            mappings:
              hostname: [items.0.host, items.1.host]
              client_ip: items.0.ips.0
              attributes:
                overflow: items.64.host
            """;

        Assert.True(CompiledDecoderPack.TryCompile(jsonPackYaml, "json.yml", out CompiledDecoderPack? jsonPack, out var jsonErrs),
            string.Join("; ", jsonErrs.Select(e => e.Message)));

        Assert.True(jsonPack!.TryDecode("""{"items":[{"ips":["192.0.2.9"]},{"host":"HOST-B"}]}""", out DecodedLogResult? jRes));
        Assert.Equal("HOST-B", jRes!.Hostname);
        Assert.Equal("192.0.2.9", jRes.ClientIp);
        Assert.False(jRes.ExtractedFields.ContainsKey("overflow"));

        // Index >= 64 must be ignored (bounded traversal cap)
        string manyItems = "{\"items\":[" + string.Join(",", Enumerable.Repeat("{\"host\":\"h\"}", 65)) + "]}";
        Assert.True(jsonPack.TryDecode(manyItems, out DecodedLogResult? capRes));
        Assert.Equal("h", capRes!.Hostname);
        Assert.False(capRes.ExtractedFields.ContainsKey("overflow"));
    }

    // -------------------------------------------------------------------------
    // 6. Default Built-In Server Loading & Overridability
    // -------------------------------------------------------------------------

    [Fact]
    public async Task ServerStartup_LoadsBuiltInPacksByDefault_AndAllowsDirectoryOverrideOrDisable()
    {
        // A. Default startup (do NOT set Siem:DecoderPacks:Directory -> uses DecoderPacksOptions.DefaultDirectory)
        string defaultDataDir = Path.Combine(Path.GetTempPath(), "sea_packs_default_" + Guid.NewGuid().ToString("N"));
        string overrideDir = Path.Combine(Path.GetTempPath(), "sea_packs_override_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(defaultDataDir);
        Directory.CreateDirectory(overrideDir);

        const string customPack = """
            id: custom-override-pack
            version: "1.0.0"
            vendor: CustomCorp
            logsource:
              product: customcorp
              service: gateway
              category: firewall
            match:
              literals:
                - "CUSTOMGW"
            parse:
              primitive: kv
              prefix: "CUSTOMGW "
            mappings:
              client_ip: src
            """;
        File.WriteAllText(Path.Combine(overrideDir, "custom.yml"), customPack, Encoding.UTF8);

        try
        {
            await using (WebApplication defaultApp = await StartTestServerAsync(defaultDataDir, packsDirectoryOverride: null))
            {
                using HttpClient client = await CreateAuthenticatedAdminClientAsync(defaultApp);
                var inv = await client.GetFromJsonAsync<DecoderPackInventoryResult>("/api/decoders/packs");
                Assert.NotNull(inv);
                Assert.Equal("loaded", inv!.DirectoryStatus);
                Assert.Equal(ExpectedBuiltInPackCount, inv.TotalLoaded);
                Assert.Equal(0, inv.TotalErrors);

                // Verify live /api/decoders/parse uses built-in FortiGate pack
                string fgLine = ReadFixtureLines("fortigate-syslog.samples.txt")[0];
                var parseResp = await client.PostAsJsonAsync("/api/decoders/parse", new ParseRawLogRequest { RawLog = fgLine });
                Assert.Equal(HttpStatusCode.OK, parseResp.StatusCode);
                string body = await parseResp.Content.ReadAsStringAsync();
                Assert.Contains("Pack:fortigate-syslog", body, StringComparison.Ordinal);
                Assert.Contains("fortigate", body, StringComparison.Ordinal);
            }

            // B. Override directory -> loads ONLY custom override pack
            await using (WebApplication customApp = await StartTestServerAsync(defaultDataDir, packsDirectoryOverride: overrideDir))
            {
                using HttpClient client = await CreateAuthenticatedAdminClientAsync(customApp);
                var inv = await client.GetFromJsonAsync<DecoderPackInventoryResult>("/api/decoders/packs");
                Assert.NotNull(inv);
                Assert.Equal("loaded", inv!.DirectoryStatus);
                Assert.Equal(1, inv.TotalLoaded);
                Assert.Equal("custom-override-pack", inv.Packs[0].Id);
            }

            // C. Empty string override -> disables built-in packs cleanly
            await using (WebApplication disabledApp = await StartTestServerAsync(defaultDataDir, packsDirectoryOverride: string.Empty))
            {
                using HttpClient client = await CreateAuthenticatedAdminClientAsync(disabledApp);
                var inv = await client.GetFromJsonAsync<DecoderPackInventoryResult>("/api/decoders/packs");
                Assert.NotNull(inv);
                Assert.Equal("disabled", inv!.DirectoryStatus);
                Assert.Equal(0, inv.TotalLoaded);
            }
        }
        finally
        {
            TryDeleteDir(defaultDataDir);
            TryDeleteDir(overrideDir);
        }
    }

    private static async Task<WebApplication> StartTestServerAsync(string storageDir, string? packsDirectoryOverride)
    {
        var configValues = new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:RulesDirectory"] = "rules",
            ["Siem:DecoderPacks:EnableHotReload"] = "false",
            ["Auth:SigningKey"] = "sea-decoder-packs-signing-key-32-bytes-minimum",
            ["Auth:AdminPassword"] = "SeaPackAdmin!2026"
        };

        if (packsDirectoryOverride is not null)
        {
            configValues["Siem:DecoderPacks:Directory"] = packsDirectoryOverride;
        }

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(configValues);
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(DecodersController).Assembly);

        WebApplication app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();
        return app;
    }

    private static async Task<HttpClient> CreateAuthenticatedAdminClientAsync(WebApplication app)
    {
        var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        var login = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Username = "admin",
            Password = "SeaPackAdmin!2026"
        });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        string token = (await login.Content.ReadFromJsonAsync<LoginResponse>())!.Token;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    private static void TryDeleteDir(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

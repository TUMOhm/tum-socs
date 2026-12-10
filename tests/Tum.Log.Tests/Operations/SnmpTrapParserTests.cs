// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Operations.Snmp;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests.Operations;

public sealed class SnmpTrapParserTests
{
    private static readonly IPAddress Peer = IPAddress.Parse("10.20.30.40");

    [Fact]
    public void Options_Clamp_MaxDatagramBytes_To_Bounds()
    {
        var opts = new SnmpTrapListenerOptions();
        Assert.Equal(32_768, opts.MaxDatagramBytes);
        Assert.False(opts.IsEnabled);

        opts.MaxDatagramBytes = 100;
        Assert.Equal(512, opts.MaxDatagramBytes);

        opts.MaxDatagramBytes = 100_000;
        Assert.Equal(65_507, opts.MaxDatagramBytes);

        opts.UdpPort = 162;
        Assert.True(opts.IsEnabled);
    }

    [Fact]
    public void Parse_Valid_SnmpV1_Trap_Maps_Entry_Without_Leaking_Community()
    {
        const string secretCommunity = "super-secret-comm";
        byte[] packet = BuildV1Trap(
            secretCommunity,
            "1.3.6.1.4.1.9.9.1",
            IPAddress.Parse("192.168.1.50"),
            genericTrap: 2,
            specificTrap: 0,
            timeTicks: 12345,
            ("1.3.6.1.2.1.2.2.1.1.1", 1, null));

        var opts = new SnmpTrapListenerOptions
        {
            AllowedCommunities = { secretCommunity }
        };

        var result = SnmpTrapParser.TryParse(packet, Peer, 51234, opts);

        Assert.True(result.Success, result.RejectionReason);
        Assert.NotNull(result.Entry);
        Assert.Equal("SNMP.Trap", result.Entry!.EventName);
        Assert.Equal("Warning", result.Entry.Severity);
        Assert.Equal(LogCategory.AuditTrail, result.Entry.Category);
        Assert.Equal(Peer.ToString(), result.Entry.ClientIp);
        Assert.Null(result.Entry.UserId);
        Assert.DoesNotContain(secretCommunity, result.Entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Equal("SNMPv1", result.Entry.Attributes!["Protocol"]);
        Assert.Equal("192.168.1.50", result.Entry.Attributes["snmp_agent_addr"]);
        Assert.Equal("1.3.6.1.6.3.1.1.5.3", result.Entry.Attributes["snmp_trap_oid"]);
        Assert.Equal("51234", result.Entry.Attributes["SourcePort"]);
    }

    [Fact]
    public void Parse_SnmpV1_AuthFailure_Maps_To_SecurityThreat()
    {
        byte[] packet = BuildV1Trap("pub", "1.3.6.1.4.1.9", Peer, genericTrap: 4, specificTrap: 0, timeTicks: 10);
        var opts = new SnmpTrapListenerOptions { AllowedCommunities = { "pub" } };

        var result = SnmpTrapParser.TryParse(packet, Peer, 161, opts);

        Assert.True(result.Success, result.RejectionReason);
        Assert.Equal(LogCategory.SecurityThreat, result.Entry!.Category);
        Assert.Equal("Warning", result.Entry.Severity);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Parse_Valid_SnmpV2c_Trap_And_Inform(bool isInform)
    {
        const string community = "v2-secret";
        byte[] packet = BuildV2cPacket(
            community,
            isInform,
            "1.3.6.1.4.1.8072.2.3.0.1",
            ("1.3.6.1.4.1.8072.2.3.2.1", null, "link-flapped"));

        var opts = new SnmpTrapListenerOptions { AllowedCommunities = { community } };
        var result = SnmpTrapParser.TryParse(packet, Peer, 40000, opts);

        Assert.True(result.Success, result.RejectionReason);
        Assert.Equal(isInform ? "SNMP.Inform" : "SNMP.Trap", result.Entry!.EventName);
        Assert.Equal("SNMPv2c", result.Entry.Attributes!["Protocol"]);
        Assert.Equal("1.3.6.1.4.1.8072.2.3.0.1", result.Entry.Attributes["snmp_trap_oid"]);
        Assert.Null(result.Entry.UserId);
        Assert.DoesNotContain(community, result.Entry.PayloadSanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_Community_Fails_Closed_By_Default_And_On_Mismatch()
    {
        byte[] packet = BuildV2cPacket("public", isInform: false, "1.3.6.1.6.3.1.1.5.1");

        var defaultOpts = new SnmpTrapListenerOptions();
        Assert.False(SnmpTrapParser.TryParse(packet, Peer, 161, defaultOpts).Success);

        var wrongOpts = new SnmpTrapListenerOptions { AllowedCommunities = { "private" } };
        Assert.False(SnmpTrapParser.TryParse(packet, Peer, 161, wrongOpts).Success);

        var allowAllOpts = new SnmpTrapListenerOptions { AllowAnyCommunity = true };
        Assert.True(SnmpTrapParser.TryParse(packet, Peer, 161, allowAllOpts).Success);
    }

    [Theory]
    [InlineData(SnmpV3AuthProtocol.HmacSha256)]
    [InlineData(SnmpV3AuthProtocol.HmacSha1)]
    public void Parse_Valid_SnmpV3_AuthNoPriv_Succeeds(SnmpV3AuthProtocol authProtocol)
    {
        var user = new SnmpV3UserOptions
        {
            Username = "siem-trap-user",
            SecurityLevel = SnmpV3SecurityLevel.AuthNoPriv,
            AuthProtocol = authProtocol,
            AuthPassphrase = "auth-passphrase-12345"
        };
        var opts = new SnmpTrapListenerOptions { V3Users = { user } };

        byte[] packet = BuildV3Packet(
            user,
            authFlag: true,
            privFlag: false,
            engineId: [0x80, 0x00, 0x1F, 0x88, 0x01, 0x02],
            engineBoots: 3,
            engineTime: 4200,
            trapOid: "1.3.6.1.6.3.1.1.5.4");

        var result = SnmpTrapParser.TryParse(packet, Peer, 50162, opts);

        Assert.True(result.Success, result.RejectionReason);
        Assert.Equal("SNMP.Trap", result.Entry!.EventName);
        Assert.Equal("siem-trap-user", result.Entry.UserId);
        Assert.Equal("SNMPv3", result.Entry.Attributes!["Protocol"]);
        Assert.Equal("AuthNoPriv", result.Entry.Attributes["snmp_security_level"]);
        Assert.Equal("1.3.6.1.6.3.1.1.5.4", result.Entry.Attributes["snmp_trap_oid"]);
    }

    [Theory]
    [InlineData(SnmpV3AuthProtocol.HmacSha256)]
    [InlineData(SnmpV3AuthProtocol.HmacSha1)]
    public void Parse_Valid_SnmpV3_AuthPriv_Aes128_Succeeds(SnmpV3AuthProtocol authProtocol)
    {
        var user = new SnmpV3UserOptions
        {
            Username = "siem-priv-user",
            SecurityLevel = SnmpV3SecurityLevel.AuthPriv,
            AuthProtocol = authProtocol,
            AuthPassphrase = "auth-secret-passphrase",
            PrivProtocol = SnmpV3PrivProtocol.Aes128,
            PrivPassphrase = "priv-secret-passphrase"
        };
        var opts = new SnmpTrapListenerOptions { V3Users = { user } };

        byte[] packet = BuildV3Packet(
            user,
            authFlag: true,
            privFlag: true,
            engineId: [0x80, 0x00, 0x00, 0x09, 0x03, 0xAA, 0xBB],
            engineBoots: 7,
            engineTime: 9001,
            trapOid: "1.3.6.1.4.1.9.9.43.2.0.1");

        var result = SnmpTrapParser.TryParse(packet, Peer, 50162, opts);

        Assert.True(result.Success, result.RejectionReason);
        Assert.Equal("SNMP.Trap", result.Entry!.EventName);
        Assert.Equal("siem-priv-user", result.Entry.UserId);
        Assert.Equal("AuthPriv", result.Entry.Attributes!["snmp_security_level"]);
        Assert.Equal("1.3.6.1.4.1.9.9.43.2.0.1", result.Entry.Attributes["snmp_trap_oid"]);
    }

    [Fact]
    public void Parse_SnmpV3_Fails_Closed_On_Unknown_User_Tampered_Hmac_And_Downgrade()
    {
        var user = new SnmpV3UserOptions
        {
            Username = "strict-user",
            SecurityLevel = SnmpV3SecurityLevel.AuthPriv,
            AuthProtocol = SnmpV3AuthProtocol.HmacSha256,
            AuthPassphrase = "strong-auth-password",
            PrivProtocol = SnmpV3PrivProtocol.Aes128,
            PrivPassphrase = "strong-priv-password"
        };
        var opts = new SnmpTrapListenerOptions { V3Users = { user } };

        byte[] validPriv = BuildV3Packet(user, authFlag: true, privFlag: true, [0x80, 0x01, 0x02], 1, 100, "1.3.6.1.6.3.1.1.5.1");

        // 1. Unknown user
        var emptyOpts = new SnmpTrapListenerOptions();
        Assert.False(SnmpTrapParser.TryParse(validPriv, Peer, 162, emptyOpts).Success);

        // 2. Tampered packet (flip last byte -> HMAC mismatch)
        byte[] tampered = (byte[])validPriv.Clone();
        tampered[^1] ^= 0xFF;
        Assert.False(SnmpTrapParser.TryParse(tampered, Peer, 162, opts).Success);

        // 3. Downgraded msgFlags (AuthNoPriv packet sent for AuthPriv user)
        byte[] downgraded = BuildV3Packet(user, authFlag: true, privFlag: false, [0x80, 0x01, 0x02], 1, 100, "1.3.6.1.6.3.1.1.5.1");
        Assert.False(SnmpTrapParser.TryParse(downgraded, Peer, 162, opts).Success);

        // 4. Downgraded NoAuthNoPriv packet sent for AuthPriv user
        byte[] unauthed = BuildV3Packet(user, authFlag: false, privFlag: false, [0x80, 0x01, 0x02], 1, 100, "1.3.6.1.6.3.1.1.5.1");
        Assert.False(SnmpTrapParser.TryParse(unauthed, Peer, 162, opts).Success);
    }

    [Fact]
    public void Parse_Rejects_Malformed_Truncated_And_Oversized_Datagrams()
    {
        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true, MaxDatagramBytes = 512 };

        Assert.False(SnmpTrapParser.TryParse(ReadOnlyMemory<byte>.Empty, Peer, 162, opts).Success);
        Assert.False(SnmpTrapParser.TryParse(new byte[] { 0x30, 0x80 }, Peer, 162, opts).Success);

        byte[] valid = BuildV2cPacket("public", isInform: false, "1.3.6.1.6.3.1.1.5.1");
        Assert.False(SnmpTrapParser.TryParse(valid.AsMemory(0, valid.Length - 3), Peer, 162, opts).Success);
        Assert.False(SnmpTrapParser.TryParse(new byte[513], Peer, 162, opts).Success);
    }

    [Fact]
    public void Parse_Enforces_MaxVarBinds_MaxOidArcs_MaxValueBytes_And_MaxBerDepth()
    {
        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true, MaxDatagramBytes = 65_507 };

        // 1. VarBinds > 128
        var tooManyVarBinds = Enumerable.Range(0, SnmpTrapParser.MaxVarBinds + 1)
            .Select(i => ("1.3.6.1.4.1.1." + i, (string?)null, (string?)"v"))
            .ToArray();
        byte[] vbPacket = BuildV2cPacket("public", false, "1.3.6.1.6.3.1.1.5.1", tooManyVarBinds);
        Assert.False(SnmpTrapParser.TryParse(vbPacket, Peer, 162, opts).Success);

        // 2. ValueBytes > 2048
        byte[] bigValPacket = BuildV2cPacket("public", false, "1.3.6.1.6.3.1.1.5.1", ("1.3.6.1.4.1.1.1", null, new string('A', SnmpTrapParser.MaxValueBytes + 1)));
        Assert.False(SnmpTrapParser.TryParse(bigValPacket, Peer, 162, opts).Success);

        // 3. OID arcs > 128
        string deepOid = "1.3." + string.Join('.', Enumerable.Repeat("1", SnmpTrapParser.MaxOidArcs));
        byte[] deepOidPacket = BuildV2cPacket("public", false, "1.3.6.1.6.3.1.1.5.1", (deepOid, null, "x"));
        Assert.False(SnmpTrapParser.TryParse(deepOidPacket, Peer, 162, opts).Success);

        // 4. BER depth > 16 inside varbind value
        byte[] deepBerPacket = BuildV2cWithCustomVarBind(w =>
        {
            w.WriteObjectIdentifier("1.3.6.1.4.1.1");
            var scopes = new Stack<AsnWriter.Scope>();
            for (int d = 0; d < 16; d++)
            {
                scopes.Push(w.PushSequence());
            }
            w.WriteInteger(42);
            while (scopes.Count > 0)
            {
                scopes.Pop().Dispose();
            }
        });
        Assert.False(SnmpTrapParser.TryParse(deepBerPacket, Peer, 162, opts).Success);
    }

    [Theory]
    [InlineData(SnmpV3AuthProtocol.HmacSha256, 24, true)]
    [InlineData(SnmpV3AuthProtocol.HmacSha256, 16, false)]
    [InlineData(SnmpV3AuthProtocol.HmacSha1, 12, true)]
    [InlineData(SnmpV3AuthProtocol.HmacSha1, 16, false)]
    public void Parse_SnmpV3_Verifies_Rfc7860_And_Rfc3414_Mac_Lengths_Independently(
        SnmpV3AuthProtocol protocol,
        int macLength,
        bool expectedSuccess)
    {
        var user = new SnmpV3UserOptions
        {
            Username = "rfc-wire-user",
            SecurityLevel = SnmpV3SecurityLevel.AuthNoPriv,
            AuthProtocol = protocol,
            AuthPassphrase = "independent-wire-passphrase"
        };
        var opts = new SnmpTrapListenerOptions { V3Users = { user } };

        byte[] packet = BuildV3Packet(
            user,
            authFlag: true,
            privFlag: false,
            engineId: [0x80, 0x00, 0x1F, 0x88, 0x04, 0x55],
            engineBoots: 2,
            engineTime: 1000,
            trapOid: "1.3.6.1.6.3.1.1.5.3",
            macLengthOverride: macLength,
            useIndependentKeyGen: true);

        var result = SnmpTrapParser.TryParse(packet, Peer, 162, opts);
        Assert.Equal(expectedSuccess, result.Success);
    }

    [Fact]
    public void Parse_SnmpV3_Enforces_Usm_Timeliness_After_Hmac_And_Caches_Key_Expansion()
    {
        var user = new SnmpV3UserOptions
        {
            Username = "timeliness-user",
            SecurityLevel = SnmpV3SecurityLevel.AuthNoPriv,
            AuthProtocol = SnmpV3AuthProtocol.HmacSha256,
            AuthPassphrase = "timeliness-passphrase-123"
        };
        var opts = new SnmpTrapListenerOptions { V3Users = { user } };
        byte[] engineId = [0x80, 0x00, 0x00, 0x09, 0x01, 0x02];

        // 1. Initial authenticated packet establishes engineBoots=5, engineTime=1000.
        byte[] p1 = BuildV3Packet(user, true, false, engineId, 5, 1000, "1.3.6.1.6.3.1.1.5.1");
        Assert.True(SnmpTrapParser.TryParse(p1, Peer, 162, opts).Success);

        // 2. Tampered packet with future boots must fail HMAC and NOT advance timeliness state.
        byte[] tampered = BuildV3Packet(user, true, false, engineId, 99, 5000, "1.3.6.1.6.3.1.1.5.1");
        tampered[^1] ^= 0xFF;
        Assert.False(SnmpTrapParser.TryParse(tampered, Peer, 162, opts).Success);

        // 3. Valid packet at boots=5, time=1005 still succeeds (cached Ku reused, state uncorrupted by tampered packet).
        byte[] p2 = BuildV3Packet(user, true, false, engineId, 5, 1005, "1.3.6.1.6.3.1.1.5.1");
        Assert.True(SnmpTrapParser.TryParse(p2, Peer, 162, opts).Success);

        // 4. Stale engineTime (> 150s behind) and lower engineBoots must be rejected.
        byte[] staleTime = BuildV3Packet(user, true, false, engineId, 5, 800, "1.3.6.1.6.3.1.1.5.1");
        Assert.False(SnmpTrapParser.TryParse(staleTime, Peer, 162, opts).Success);

        byte[] lowerBoots = BuildV3Packet(user, true, false, engineId, 4, 1005, "1.3.6.1.6.3.1.1.5.1");
        Assert.False(SnmpTrapParser.TryParse(lowerBoots, Peer, 162, opts).Success);

        // 5. Clock drift refresh: advancing engineTime updates baseline so 1040 (< 1200 - 150) is rejected.
        byte[] advancedTime = BuildV3Packet(user, true, false, engineId, 5, 1200, "1.3.6.1.6.3.1.1.5.1");
        Assert.True(SnmpTrapParser.TryParse(advancedTime, Peer, 162, opts).Success);
        byte[] staleAfterAdvance = BuildV3Packet(user, true, false, engineId, 5, 1040, "1.3.6.1.6.3.1.1.5.1");
        Assert.False(SnmpTrapParser.TryParse(staleAfterAdvance, Peer, 162, opts).Success);

        // 6. Advancing engineBoots resets time baseline; latched engineBoots == int.MaxValue must be rejected.
        byte[] nextBoot = BuildV3Packet(user, true, false, engineId, 6, 10, "1.3.6.1.6.3.1.1.5.1");
        Assert.True(SnmpTrapParser.TryParse(nextBoot, Peer, 162, opts).Success);
        byte[] maxBoots = BuildV3Packet(user, true, false, engineId, int.MaxValue, 1005, "1.3.6.1.6.3.1.1.5.1");
        Assert.False(SnmpTrapParser.TryParse(maxBoots, Peer, 162, opts).Success);
    }

    public static TheoryData<string> InvalidNotificationVarBindCases() =>
        new()
        {
            "EmptyVarBinds",
            "WrongFirstOid",
            "SysUpTimeNotTimeTicks",
            "MissingTrapOid",
            "TrapOidAsOctetString"
        };

    private static readonly Dictionary<string, (string Oid, Asn1Tag Tag, Action<AsnWriter> WriteVal)[]> InvalidNotificationVarBindMap = new()
    {
        ["EmptyVarBinds"] = Array.Empty<(string, Asn1Tag, Action<AsnWriter>)>(),
        ["WrongFirstOid"] =
        [
            ("1.3.6.1.4.1.1.1", new Asn1Tag(TagClass.Application, 3), w => w.WriteInteger(1, new Asn1Tag(TagClass.Application, 3))),
            ("1.3.6.1.6.3.1.1.4.1.0", Asn1Tag.ObjectIdentifier, w => w.WriteObjectIdentifier("1.3.6.1.6.3.1.1.5.1"))
        ],
        ["SysUpTimeNotTimeTicks"] =
        [
            ("1.3.6.1.2.1.1.3.0", Asn1Tag.Integer, w => w.WriteInteger(100)),
            ("1.3.6.1.6.3.1.1.4.1.0", Asn1Tag.ObjectIdentifier, w => w.WriteObjectIdentifier("1.3.6.1.6.3.1.1.5.1"))
        ],
        ["MissingTrapOid"] =
        [
            ("1.3.6.1.2.1.1.3.0", new Asn1Tag(TagClass.Application, 3), w => w.WriteInteger(100, new Asn1Tag(TagClass.Application, 3)))
        ],
        ["TrapOidAsOctetString"] =
        [
            ("1.3.6.1.2.1.1.3.0", new Asn1Tag(TagClass.Application, 3), w => w.WriteInteger(100, new Asn1Tag(TagClass.Application, 3))),
            ("1.3.6.1.6.3.1.1.4.1.0", Asn1Tag.PrimitiveOctetString, w => w.WriteOctetString(Encoding.UTF8.GetBytes("1.3.6.1.6.3.1.1.5.1")))
        ]
    };

    [Theory]
    [MemberData(nameof(InvalidNotificationVarBindCases))]
    public void Parse_Rejects_Invalid_Notification_VarBind_Order_Or_Types(string caseName)
    {
        var varBinds = InvalidNotificationVarBindMap[caseName];
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(Encoding.UTF8.GetBytes("public"));
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 7, true)))
            {
                writer.WriteInteger(1001);
                writer.WriteInteger(0);
                writer.WriteInteger(0);
                using (writer.PushSequence())
                {
                    foreach (var (oid, _, writeVal) in varBinds)
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(oid);
                            writeVal(writer);
                        }
                    }
                }
            }
        }

        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true };
        Assert.False(SnmpTrapParser.TryParse(writer.Encode(), Peer, 162, opts).Success);
    }

    [Fact]
    public void Parse_Rejects_Unsupported_Constructed_Universal_Tag_Without_Throwing()
    {
        byte[] packet = BuildV2cWithCustomVarBind(w =>
        {
            w.WriteObjectIdentifier("1.3.6.1.4.1.1.1");
            using (w.PushSetOf())
            {
                w.WriteInteger(1);
            }
        });

        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true };
        var result = SnmpTrapParser.TryParse(packet, Peer, 162, opts);
        Assert.False(result.Success);
    }

    [Fact]
    public void Parse_Rejects_Oversized_Integer_Before_Formatting()
    {
        byte[] bigIntBytes = new byte[SnmpTrapParser.MaxValueBytes + 1];
        bigIntBytes[0] = 0x01; // positive BigInteger

        byte[] packet = BuildV2cWithCustomVarBind(w =>
        {
            w.WriteObjectIdentifier("1.3.6.1.4.1.1.1");
            w.WriteInteger(new System.Numerics.BigInteger(bigIntBytes, isUnsigned: true, isBigEndian: true));
        });

        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true, MaxDatagramBytes = 65_507 };
        Assert.False(SnmpTrapParser.TryParse(packet, Peer, 162, opts).Success);
    }

    [Fact]
    public void Parse_Rejects_Deeply_Nested_Constructed_OctetString()
    {
        byte[] nestedOctetString = BuildNestedConstructedOctetString(depth: SnmpTrapParser.MaxBerDepth + 2);
        byte[] packet = BuildV2cWithCustomVarBind(w =>
        {
            w.WriteObjectIdentifier("1.3.6.1.4.1.1.1");
            w.WriteEncodedValue(nestedOctetString);
        });

        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true };
        Assert.False(SnmpTrapParser.TryParse(packet, Peer, 162, opts).Success);
    }

    [Theory]
    [InlineData(0, 0, "1.3.6.1.6.3.1.1.5.1")]
    [InlineData(1, 0, "1.3.6.1.6.3.1.1.5.2")]
    [InlineData(3, 0, "1.3.6.1.6.3.1.1.5.4")]
    [InlineData(5, 0, "1.3.6.1.6.3.1.1.5.6")]
    [InlineData(6, 42, "1.3.6.1.4.1.9.9.1.0.42")]
    public void Parse_SnmpV1_Maps_Generic_And_EnterpriseSpecific_TrapOids(int genericTrap, int specificTrap, string expectedTrapOid)
    {
        byte[] packet = BuildV1Trap("pub", "1.3.6.1.4.1.9.9.1", IPAddress.Parse("10.0.0.5"), genericTrap, specificTrap, 777);
        var opts = new SnmpTrapListenerOptions { AllowedCommunities = { "pub" } };

        var result = SnmpTrapParser.TryParse(packet, Peer, 162, opts);
        Assert.True(result.Success, result.RejectionReason);
        Assert.Equal(expectedTrapOid, result.Entry!.Attributes!["snmp_trap_oid"]);
        Assert.Equal("1.3.6.1.4.1.9.9.1", result.Entry.Attributes["snmp_enterprise"]);
    }

    public static TheoryData<string> VarBindValueTypeCases() =>
        new()
        {
            "IpAddress",
            "Counter32",
            "Gauge32",
            "Opaque",
            "Counter64",
            "Null"
        };

    private static readonly Dictionary<string, (Action<AsnWriter> WriteValue, string ExpectedSubstring)> VarBindValueTypeMap = new()
    {
        ["IpAddress"] = (w => w.WriteOctetString([192, 0, 2, 10], new Asn1Tag(TagClass.Application, 0)), "192.0.2.10"),
        ["Counter32"] = (w => w.WriteInteger(123456, new Asn1Tag(TagClass.Application, 1)), "123456"),
        ["Gauge32"] = (w => w.WriteInteger(789, new Asn1Tag(TagClass.Application, 2)), "789"),
        ["Opaque"] = (w => w.WriteOctetString([0xDE, 0xAD], new Asn1Tag(TagClass.Application, 4)), "DEAD"),
        ["Counter64"] = (w => w.WriteInteger(9876543210L, new Asn1Tag(TagClass.Application, 6)), "9876543210"),
        ["Null"] = (w => w.WriteNull(), "1.3.6.1.4.1.99.1.0=")
    };

    [Theory]
    [MemberData(nameof(VarBindValueTypeCases))]
    public void Parse_Decodes_Standard_Snmp_VarBind_Value_Types(string caseName)
    {
        var (writeValue, expectedSubstring) = VarBindValueTypeMap[caseName];
        byte[] packet = BuildV2cWithCustomVarBind(w =>
        {
            w.WriteObjectIdentifier("1.3.6.1.4.1.99.1.0");
            writeValue(w);
        });

        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true };
        var result = SnmpTrapParser.TryParse(packet, Peer, 162, opts);

        Assert.True(result.Success, result.RejectionReason);
        Assert.Contains(expectedSubstring, result.Entry!.PayloadSanitized, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Parse_Rejects_Constructed_Sequence_VarBind_Exceeding_MaxValueBytes()
    {
        byte[] half = Encoding.UTF8.GetBytes(new string('X', 1100));
        byte[] packet = BuildV2cWithCustomVarBind(w =>
        {
            w.WriteObjectIdentifier("1.3.6.1.4.1.99.2.0");
            using (w.PushSequence())
            {
                w.WriteOctetString(half);
                w.WriteOctetString(half);
            }
        });

        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true, MaxDatagramBytes = 65_507 };
        Assert.False(SnmpTrapParser.TryParse(packet, Peer, 162, opts).Success);
    }

    public static TheoryData<string, byte[]> MalformedAndUnsupportedPacketCases()
    {
        var data = new TheoryData<string, byte[]>();

        // 1. Trailing bytes after valid v2c packet
        byte[] valid = BuildV2cPacket("public", false, "1.3.6.1.6.3.1.1.5.1");
        byte[] withTrailing = [.. valid, 0x05, 0x00];
        data.Add("TrailingBytes", withTrailing);

        // 2. Unsupported SNMP version (99)
        var verWriter = new AsnWriter(AsnEncodingRules.BER);
        using (verWriter.PushSequence())
        {
            verWriter.WriteInteger(99);
            verWriter.WriteOctetString("public"u8);
        }
        data.Add("UnsupportedVersion", verWriter.Encode());

        // 3. Unsupported PDU tag (GetRequest ContextSpecific 0)
        var pduWriter = new AsnWriter(AsnEncodingRules.BER);
        using (pduWriter.PushSequence())
        {
            pduWriter.WriteInteger(1);
            pduWriter.WriteOctetString("public"u8);
            using (pduWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                pduWriter.WriteInteger(1);
                pduWriter.WriteInteger(0);
                pduWriter.WriteInteger(0);
                using (pduWriter.PushSequence()) { }
            }
        }
        data.Add("UnsupportedPduTag", pduWriter.Encode());

        // 4. SNMPv3 Priv-without-Auth invalid msgFlags (0x02)
        var v3BadFlags = new AsnWriter(AsnEncodingRules.BER);
        using (v3BadFlags.PushSequence())
        {
            v3BadFlags.WriteInteger(3);
            using (v3BadFlags.PushSequence())
            {
                v3BadFlags.WriteInteger(1);
                v3BadFlags.WriteInteger(65507);
                v3BadFlags.WriteOctetString([0x02]);
                v3BadFlags.WriteInteger(3);
            }
            v3BadFlags.WriteOctetString(Array.Empty<byte>());
            v3BadFlags.WriteOctetString(Array.Empty<byte>());
        }
        data.Add("V3PrivWithoutAuth", v3BadFlags.Encode());

        return data;
    }

    [Theory]
    [MemberData(nameof(MalformedAndUnsupportedPacketCases))]
    public void Parse_Rejects_TrailingBytes_UnsupportedVersion_UnsupportedPdu_And_InvalidV3Flags(string _, byte[] packet)
    {
        var opts = new SnmpTrapListenerOptions { AllowAnyCommunity = true };
        Assert.False(SnmpTrapParser.TryParse(packet, Peer, 162, opts).Success);
    }

    [Fact]
    public void Parse_SnmpV3_PrivWithoutAuth_ReturnsExpectedRejectionReason()
    {
        var v3BadFlags = new AsnWriter(AsnEncodingRules.BER);
        using (v3BadFlags.PushSequence())
        {
            v3BadFlags.WriteInteger(3);
            using (v3BadFlags.PushSequence())
            {
                v3BadFlags.WriteInteger(1);
                v3BadFlags.WriteInteger(65507);
                v3BadFlags.WriteOctetString([0x02]);
                v3BadFlags.WriteInteger(3);
            }
            v3BadFlags.WriteOctetString(Array.Empty<byte>());
            v3BadFlags.WriteOctetString(Array.Empty<byte>());
        }

        var result = SnmpTrapParser.TryParse(v3BadFlags.Encode(), Peer, 162, new SnmpTrapListenerOptions());
        Assert.False(result.Success);
        Assert.Equal("Invalid SNMPv3 msgFlags: priv without auth.", result.RejectionReason);
    }

    [Fact]
    public void CheckAndUpdateUsmTimeliness_RefreshesForwardSampleBeforeStaleTimeCheck()
    {
        var opts = new SnmpTrapListenerOptions();
        byte[] engineId = [0x80, 0x00, 0x00, 0x09, 0x01, 0x03];

        Assert.True(SnmpTrapParser.CheckAndUpdateUsmTimeliness(opts, engineId, engineBoots: 5, engineTime: 1000, nowSecondsOverride: 0));
        Assert.True(SnmpTrapParser.CheckAndUpdateUsmTimeliness(opts, engineId, engineBoots: 5, engineTime: 1200, nowSecondsOverride: 400));
        Assert.False(SnmpTrapParser.CheckAndUpdateUsmTimeliness(opts, engineId, engineBoots: 5, engineTime: 1040, nowSecondsOverride: 400));
        Assert.True(SnmpTrapParser.CheckAndUpdateUsmTimeliness(opts, engineId, engineBoots: 5, engineTime: 1205, nowSecondsOverride: 405));
    }

    [Fact]
    public void Parse_SnmpV2c_RejectsNegativeErrorIndex()
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString("public"u8);
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 7, true)))
            {
                writer.WriteInteger(-1);
                writer.WriteInteger(0);
                writer.WriteInteger(-1);
                using (writer.PushSequence())
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.3.6.1.2.1.1.3.0");
                        writer.WriteInteger(100, new Asn1Tag(TagClass.Application, 3));
                    }
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.3.6.1.6.3.1.1.4.1.0");
                        writer.WriteObjectIdentifier("1.3.6.1.6.3.1.1.5.1");
                    }
                }
            }
        }

        var result = SnmpTrapParser.TryParse(writer.Encode(), Peer, 162, new SnmpTrapListenerOptions { AllowAnyCommunity = true });
        Assert.False(result.Success);
        Assert.Equal("Invalid SNMPv2/v3 PDU header.", result.RejectionReason);
    }

    [Fact]
    public void Parse_SnmpV3_AuthPriv_RejectsTrailingOuterMessageField()
    {
        var user = new SnmpV3UserOptions
        {
            Username = "priv-trailing",
            SecurityLevel = SnmpV3SecurityLevel.AuthPriv,
            AuthProtocol = SnmpV3AuthProtocol.HmacSha256,
            AuthPassphrase = "auth-password-1234",
            PrivProtocol = SnmpV3PrivProtocol.Aes128,
            PrivPassphrase = "priv-password-1234"
        };
        var opts = new SnmpTrapListenerOptions { V3Users = { user } };
        byte[] engineId = [0x80, 0x00, 0x00, 0x09, 0x01, 0x04];
        byte[] valid = BuildV3Packet(user, authFlag: true, privFlag: true, engineId, 1, 100, "1.3.6.1.6.3.1.1.5.1");

        // Re-encode outer SEQUENCE with an extra NULL field after encryptedPDU, then re-sign HMAC.
        var root = new AsnReader(valid, AsnEncodingRules.BER);
        var msg = root.ReadSequence();
        int version = (int)msg.ReadInteger();
        byte[] globalData = msg.ReadEncodedValue().ToArray();
        byte[] usmBytes = msg.ReadOctetString();
        byte[] encryptedPdu = msg.ReadOctetString();

        byte[] EncodeWithTrailing(byte[] authBytes)
        {
            var usmReader = new AsnReader(usmBytes, AsnEncodingRules.BER);
            var usmSeq = usmReader.ReadSequence();
            byte[] eId = usmSeq.ReadOctetString();
            int boots = (int)usmSeq.ReadInteger();
            int time = (int)usmSeq.ReadInteger();
            byte[] uName = usmSeq.ReadOctetString();
            _ = usmSeq.ReadOctetString();
            byte[] privP = usmSeq.ReadOctetString();

            var usmW = new AsnWriter(AsnEncodingRules.BER);
            using (usmW.PushSequence())
            {
                usmW.WriteOctetString(eId);
                usmW.WriteInteger(boots);
                usmW.WriteInteger(time);
                usmW.WriteOctetString(uName);
                usmW.WriteOctetString(authBytes);
                usmW.WriteOctetString(privP);
            }

            var w = new AsnWriter(AsnEncodingRules.BER);
            using (w.PushSequence())
            {
                w.WriteInteger(version);
                w.WriteEncodedValue(globalData);
                w.WriteOctetString(usmW.Encode());
                w.WriteOctetString(encryptedPdu);
                w.WriteNull();
            }
            return w.Encode();
        }

        byte[] unsigned = EncodeWithTrailing(new byte[24]);
        byte[] authKey = SnmpTrapParser.LocalizeKey(user.AuthPassphrase, engineId, HashAlgorithmName.SHA256);
        byte[] mac = HMACSHA256.HashData(authKey, unsigned)[..24];
        byte[] signedWithTrailing = EncodeWithTrailing(mac);

        var result = SnmpTrapParser.TryParse(signedWithTrailing, Peer, 162, opts);
        Assert.False(result.Success);
        Assert.Equal("Trailing data after ScopedPDU.", result.RejectionReason);
    }

    [Fact]
    public void Parse_SnmpV3_NoAuthNoPriv_Succeeds_When_Configured()
    {
        var user = new SnmpV3UserOptions
        {
            Username = "noauth-user",
            SecurityLevel = SnmpV3SecurityLevel.NoAuthNoPriv
        };
        var opts = new SnmpTrapListenerOptions { V3Users = { user } };
        byte[] packet = BuildV3Packet(user, authFlag: false, privFlag: false, [0x80, 0x01], 0, 0, "1.3.6.1.6.3.1.1.5.1");

        var result = SnmpTrapParser.TryParse(packet, Peer, 162, opts);
        Assert.True(result.Success, result.RejectionReason);
        Assert.Equal("NoAuthNoPriv", result.Entry!.Attributes!["snmp_security_level"]);
    }

    public static TheoryData<string> AdditionalErrorBranchCases() =>
        new()
        {
            "V1UnauthorizedCommunity",
            "V1WrongPduTag",
            "V1InvalidAgentAddrTag",
            "V1InvalidAgentAddrLen",
            "V1InvalidGenericTrap",
            "V1InvalidTimeStamp",
            "V1TrailingBytesInPdu",
            "V2MissingPdu",
            "V2TrailingBytesAfterPdu",
            "V3UnsupportedSecModel",
            "V3MalformedUsmParams",
            "V3MissingUsername",
            "V3MissingEngineId",
            "V3InvalidPrivParamsLen",
            "V3MissingPduInScopedPdu"
        };

    private static SnmpV3UserOptions CreateErrorBranchV3User(SnmpV3SecurityLevel level) =>
        new()
        {
            Username = "v3-err-user",
            SecurityLevel = level,
            AuthProtocol = SnmpV3AuthProtocol.HmacSha256,
            AuthPassphrase = "v3-err-auth-passphrase",
            PrivProtocol = SnmpV3PrivProtocol.Aes128,
            PrivPassphrase = "v3-err-priv-passphrase"
        };

    private static byte[] BuildV1Raw(string community, Action<AsnWriter> writeBody)
    {
        var w = new AsnWriter(AsnEncodingRules.BER);
        using (w.PushSequence())
        {
            w.WriteInteger(0);
            w.WriteOctetString(Encoding.UTF8.GetBytes(community));
            writeBody(w);
        }
        return w.Encode();
    }

    private static byte[] BuildV3Raw(byte flags, int secModel, byte[] usmBytes, Action<AsnWriter> writeScopedPdu)
    {
        var w = new AsnWriter(AsnEncodingRules.BER);
        using (w.PushSequence())
        {
            w.WriteInteger(3);
            using (w.PushSequence())
            {
                w.WriteInteger(1);
                w.WriteInteger(65507);
                w.WriteOctetString([flags]);
                w.WriteInteger(secModel);
            }
            w.WriteOctetString(usmBytes);
            writeScopedPdu(w);
        }
        return w.Encode();
    }

    private static byte[] BuildV3SignedWithCustomUsmOrScopedPdu(
        SnmpV3UserOptions user,
        bool privFlag,
        byte[] engineId,
        byte[] privParams,
        byte[] scopedPduBytes)
    {
        byte[] Encode(byte[] authBytes)
        {
            var usm = new AsnWriter(AsnEncodingRules.BER);
            using (usm.PushSequence())
            {
                usm.WriteOctetString(engineId);
                usm.WriteInteger(1);
                usm.WriteInteger(100);
                usm.WriteOctetString(Encoding.UTF8.GetBytes(user.Username));
                usm.WriteOctetString(authBytes);
                usm.WriteOctetString(privParams);
            }
            return BuildV3Raw((byte)(0x01 | (privFlag ? 0x02 : 0x00)), 3, usm.Encode(), w =>
            {
                if (privFlag) w.WriteOctetString(scopedPduBytes);
                else w.WriteEncodedValue(scopedPduBytes);
            });
        }

        byte[] placeholder = Encode(new byte[24]);
        byte[] authKey = SnmpTrapParser.LocalizeKey(user.AuthPassphrase, engineId, HashAlgorithmName.SHA256);
        byte[] mac = HMACSHA256.HashData(authKey, placeholder);
        return Encode(mac[..24]);
    }

    private static readonly Dictionary<string, Func<byte[]>> AdditionalErrorBranchMap = new()
    {
        ["V1UnauthorizedCommunity"] = () => BuildV1Trap("wrong-comm", "1.3.6.1.4.1.9.9.1", Peer, 1, 0, 10),
        ["V1WrongPduTag"] = () => BuildV1Raw("public", w =>
        {
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 7, true)))
            {
                w.WriteInteger(1);
            }
        }),
        ["V1InvalidAgentAddrTag"] = () => BuildV1Raw("public", w =>
        {
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
            {
                w.WriteObjectIdentifier("1.3.6.1.4.1.9");
                w.WriteOctetString([1, 2, 3, 4]);
            }
        }),
        ["V1InvalidAgentAddrLen"] = () => BuildV1Raw("public", w =>
        {
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
            {
                w.WriteObjectIdentifier("1.3.6.1.4.1.9");
                w.WriteOctetString([1, 2, 3], new Asn1Tag(TagClass.Application, 0));
            }
        }),
        ["V1InvalidGenericTrap"] = () => BuildV1Raw("public", w =>
        {
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
            {
                w.WriteObjectIdentifier("1.3.6.1.4.1.9");
                w.WriteOctetString([10, 0, 0, 1], new Asn1Tag(TagClass.Application, 0));
                w.WriteInteger(-1);
                w.WriteInteger(0);
                w.WriteInteger(10, new Asn1Tag(TagClass.Application, 3));
                using (w.PushSequence()) { }
            }
        }),
        ["V1InvalidTimeStamp"] = () => BuildV1Raw("public", w =>
        {
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
            {
                w.WriteObjectIdentifier("1.3.6.1.4.1.9");
                w.WriteOctetString([10, 0, 0, 1], new Asn1Tag(TagClass.Application, 0));
                w.WriteInteger(1);
                w.WriteInteger(0);
                w.WriteInteger(10); // INTEGER instead of TimeTicks
            }
        }),
        ["V1TrailingBytesInPdu"] = () => BuildV1Raw("public", w =>
        {
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
            {
                w.WriteObjectIdentifier("1.3.6.1.4.1.9");
                w.WriteOctetString([10, 0, 0, 1], new Asn1Tag(TagClass.Application, 0));
                w.WriteInteger(1);
                w.WriteInteger(0);
                w.WriteInteger(10, new Asn1Tag(TagClass.Application, 3));
                using (w.PushSequence()) { }
                w.WriteInteger(99);
            }
        }),
        ["V2MissingPdu"] = () =>
        {
            var w = new AsnWriter(AsnEncodingRules.BER);
            using (w.PushSequence())
            {
                w.WriteInteger(1);
                w.WriteOctetString("public"u8);
            }
            return w.Encode();
        },
        ["V2TrailingBytesAfterPdu"] = () =>
        {
            var w = new AsnWriter(AsnEncodingRules.BER);
            using (w.PushSequence())
            {
                w.WriteInteger(1);
                w.WriteOctetString("public"u8);
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 7, true)))
                {
                    w.WriteInteger(1);
                    w.WriteInteger(0);
                    w.WriteInteger(0);
                    using (w.PushSequence())
                    {
                        WriteRequiredNotificationVarBinds(w, "1.3.6.1.6.3.1.1.5.1");
                    }
                }
                w.WriteInteger(1);
            }
            return w.Encode();
        },
        ["V3UnsupportedSecModel"] = () => BuildV3Raw(0x00, 1, Array.Empty<byte>(), w => { using (w.PushSequence()) { } }),
        ["V3MalformedUsmParams"] = () => BuildV3Raw(0x01, 3, [0x04, 0x01, 0x00], w => { using (w.PushSequence()) { } }),
        ["V3MissingUsername"] = () =>
        {
            var usm = new AsnWriter(AsnEncodingRules.BER);
            using (usm.PushSequence())
            {
                usm.WriteOctetString([0x80]);
                usm.WriteInteger(1);
                usm.WriteInteger(1);
                usm.WriteOctetString(Array.Empty<byte>());
                usm.WriteOctetString(new byte[24]);
                usm.WriteOctetString(Array.Empty<byte>());
            }
            return BuildV3Raw(0x01, 3, usm.Encode(), w => { using (w.PushSequence()) { } });
        },
        ["V3MissingEngineId"] = () =>
        {
            var usm = new AsnWriter(AsnEncodingRules.BER);
            using (usm.PushSequence())
            {
                usm.WriteOctetString(Array.Empty<byte>());
                usm.WriteInteger(1);
                usm.WriteInteger(1);
                usm.WriteOctetString("v3-err-user"u8);
                usm.WriteOctetString(new byte[24]);
                usm.WriteOctetString(Array.Empty<byte>());
            }
            return BuildV3Raw(0x01, 3, usm.Encode(), w => { using (w.PushSequence()) { } });
        },
        ["V3InvalidPrivParamsLen"] = () =>
        {
            var user = CreateErrorBranchV3User(SnmpV3SecurityLevel.AuthPriv);
            return BuildV3SignedWithCustomUsmOrScopedPdu(user, privFlag: true, [0x80, 0x01], [0x01, 0x02], [0x30, 0x00]);
        },
        ["V3MissingPduInScopedPdu"] = () =>
        {
            var user = CreateErrorBranchV3User(SnmpV3SecurityLevel.AuthNoPriv);
            var sp = new AsnWriter(AsnEncodingRules.BER);
            using (sp.PushSequence())
            {
                sp.WriteOctetString([0x80, 0x01]);
                sp.WriteOctetString(Array.Empty<byte>());
            }
            return BuildV3SignedWithCustomUsmOrScopedPdu(user, privFlag: false, [0x80, 0x01], Array.Empty<byte>(), sp.Encode());
        }
    };

    [Theory]
    [MemberData(nameof(AdditionalErrorBranchCases))]
    public void Parse_Rejects_Protocol_And_Header_Error_Branches(string caseName)
    {
        var opts = new SnmpTrapListenerOptions
        {
            AllowedCommunities = { "public" },
            V3Users =
            {
                CreateErrorBranchV3User(caseName == "V3InvalidPrivParamsLen"
                    ? SnmpV3SecurityLevel.AuthPriv
                    : SnmpV3SecurityLevel.AuthNoPriv)
            }
        };

        byte[] packet = AdditionalErrorBranchMap[caseName]();
        Assert.False(SnmpTrapParser.TryParse(packet, Peer, 162, opts).Success);
    }

    private static byte[] BuildV1Trap(
        string community,
        string enterpriseOid,
        IPAddress agentAddr,
        int genericTrap,
        int specificTrap,
        uint timeTicks,
        params (string Oid, int? IntVal, string? StrVal)[] varBinds)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            writer.WriteOctetString(Encoding.UTF8.GetBytes(community));
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, true)))
            {
                writer.WriteObjectIdentifier(enterpriseOid);
                writer.WriteOctetString(agentAddr.GetAddressBytes(), new Asn1Tag(TagClass.Application, 0));
                writer.WriteInteger(genericTrap);
                writer.WriteInteger(specificTrap);
                writer.WriteInteger(timeTicks, new Asn1Tag(TagClass.Application, 3));
                using (writer.PushSequence())
                {
                    foreach (var (oid, intVal, strVal) in varBinds)
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(oid);
                            if (intVal.HasValue)
                            {
                                writer.WriteInteger(intVal.Value);
                            }
                            else
                            {
                                writer.WriteOctetString(Encoding.UTF8.GetBytes(strVal ?? string.Empty));
                            }
                        }
                    }
                }
            }
        }

        return writer.Encode();
    }

    private static byte[] BuildV2cPacket(
        string community,
        bool isInform,
        string trapOid,
        params (string Oid, string? OidVal, string? StrVal)[] extraVarBinds)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(Encoding.UTF8.GetBytes(community));
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, isInform ? 6 : 7, true)))
            {
                writer.WriteInteger(1001);
                writer.WriteInteger(0);
                writer.WriteInteger(0);
                using (writer.PushSequence())
                {
                    WriteRequiredNotificationVarBinds(writer, trapOid);
                    foreach (var (oid, oidVal, strVal) in extraVarBinds)
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(oid);
                            if (oidVal != null)
                            {
                                writer.WriteObjectIdentifier(oidVal);
                            }
                            else
                            {
                                writer.WriteOctetString(Encoding.UTF8.GetBytes(strVal ?? string.Empty));
                            }
                        }
                    }
                }
            }
        }

        return writer.Encode();
    }

    private static byte[] BuildV2cWithCustomVarBind(Action<AsnWriter> writeVarBind)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(Encoding.UTF8.GetBytes("public"));
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 7, true)))
            {
                writer.WriteInteger(1001);
                writer.WriteInteger(0);
                writer.WriteInteger(0);
                using (writer.PushSequence())
                {
                    WriteRequiredNotificationVarBinds(writer, "1.3.6.1.6.3.1.1.5.1");
                    using (writer.PushSequence())
                    {
                        writeVarBind(writer);
                    }
                }
            }
        }

        return writer.Encode();
    }

    private static void WriteRequiredNotificationVarBinds(AsnWriter writer, string trapOid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.3.6.1.2.1.1.3.0");
            writer.WriteInteger(999, new Asn1Tag(TagClass.Application, 3));
        }

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.3.6.1.6.3.1.1.4.1.0");
            writer.WriteObjectIdentifier(trapOid);
        }
    }

    private static byte[] BuildNestedConstructedOctetString(int depth)
    {
        byte[] inner = [0x04, 0x01, 0x41];
        for (int i = 0; i < depth; i++)
        {
            byte[] wrapped = new byte[2 + inner.Length];
            wrapped[0] = 0x24; // Constructed OCTET STRING
            wrapped[1] = (byte)inner.Length;
            inner.CopyTo(wrapped, 2);
            inner = wrapped;
        }

        return inner;
    }

    private static byte[] LocalizeKeyIndependent(string passphrase, byte[] engineId, HashAlgorithmName alg)
    {
        byte[] passBytes = Encoding.UTF8.GetBytes(passphrase);
        byte[] expanded = new byte[1_048_576];
        for (int i = 0; i < expanded.Length; i++)
        {
            expanded[i] = passBytes[i % passBytes.Length];
        }

        byte[] ku = alg == HashAlgorithmName.SHA256
            ? SHA256.HashData(expanded)
            : SHA1.HashData(expanded);

        byte[] combined = new byte[ku.Length + engineId.Length + ku.Length];
        ku.CopyTo(combined, 0);
        engineId.CopyTo(combined, ku.Length);
        ku.CopyTo(combined, ku.Length + engineId.Length);

        return alg == HashAlgorithmName.SHA256
            ? SHA256.HashData(combined)
            : SHA1.HashData(combined);
    }

    internal static byte[] BuildV3Packet(
        SnmpV3UserOptions user,
        bool authFlag,
        bool privFlag,
        byte[] engineId,
        int engineBoots,
        int engineTime,
        string trapOid,
        int? macLengthOverride = null,
        bool useIndependentKeyGen = false)
    {
        byte[] scopedPduBytes;
        {
            var spWriter = new AsnWriter(AsnEncodingRules.BER);
            using (spWriter.PushSequence())
            {
                spWriter.WriteOctetString(engineId);
                spWriter.WriteOctetString(Array.Empty<byte>());
                using (spWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 7, true)))
                {
                    spWriter.WriteInteger(500);
                    spWriter.WriteInteger(0);
                    spWriter.WriteInteger(0);
                    using (spWriter.PushSequence())
                    {
                        WriteRequiredNotificationVarBinds(spWriter, trapOid);
                    }
                }
            }
            scopedPduBytes = spWriter.Encode();
        }

        byte[] privParams = privFlag ? [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] : Array.Empty<byte>();
        byte[] msgDataBytes = scopedPduBytes;
        if (privFlag)
        {
            var hashAlg = user.AuthProtocol == SnmpV3AuthProtocol.HmacSha256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA1;
            byte[] privKey = useIndependentKeyGen
                ? LocalizeKeyIndependent(user.PrivPassphrase, engineId, hashAlg)
                : SnmpTrapParser.LocalizeKey(user.PrivPassphrase, engineId, hashAlg);
            Span<byte> iv = stackalloc byte[16];
            BinaryPrimitives.WriteInt32BigEndian(iv[..4], engineBoots);
            BinaryPrimitives.WriteInt32BigEndian(iv.Slice(4, 4), engineTime);
            privParams.CopyTo(iv.Slice(8, 8));

            byte[] encrypted = new byte[scopedPduBytes.Length];
            Span<byte> keystream = stackalloc byte[16];
            using var aes = Aes.Create();
            aes.Key = privKey[..16];
            for (int offset = 0; offset < scopedPduBytes.Length; offset += 16)
            {
                aes.EncryptEcb(iv, keystream, PaddingMode.None);
                int blockLen = Math.Min(16, scopedPduBytes.Length - offset);
                for (int i = 0; i < blockLen; i++)
                {
                    encrypted[offset + i] = (byte)(scopedPduBytes[offset + i] ^ keystream[i]);
                }

                if (blockLen == 16)
                {
                    encrypted.AsSpan(offset, 16).CopyTo(iv);
                }
            }
            msgDataBytes = encrypted;
        }

        int macLen = authFlag
            ? (macLengthOverride ?? (user.AuthProtocol == SnmpV3AuthProtocol.HmacSha256 ? 24 : 12))
            : 0;
        byte[] authPlaceholder = new byte[macLen];

        byte[] EncodeWithAuth(byte[] authBytes)
        {
            var usmWriter = new AsnWriter(AsnEncodingRules.BER);
            using (usmWriter.PushSequence())
            {
                usmWriter.WriteOctetString(engineId);
                usmWriter.WriteInteger(engineBoots);
                usmWriter.WriteInteger(engineTime);
                usmWriter.WriteOctetString(Encoding.UTF8.GetBytes(user.Username));
                usmWriter.WriteOctetString(authBytes);
                usmWriter.WriteOctetString(privParams);
            }
            byte[] usmBytes = usmWriter.Encode();

            var msgWriter = new AsnWriter(AsnEncodingRules.BER);
            using (msgWriter.PushSequence())
            {
                msgWriter.WriteInteger(3);
                using (msgWriter.PushSequence())
                {
                    msgWriter.WriteInteger(777);
                    msgWriter.WriteInteger(65507);
                    byte flags = (byte)((authFlag ? 0x01 : 0) | (privFlag ? 0x02 : 0));
                    msgWriter.WriteOctetString([flags]);
                    msgWriter.WriteInteger(3);
                }
                msgWriter.WriteOctetString(usmBytes);
                if (privFlag)
                {
                    msgWriter.WriteOctetString(msgDataBytes);
                }
                else
                {
                    msgWriter.WriteEncodedValue(msgDataBytes);
                }
            }
            return msgWriter.Encode();
        }

        byte[] packet = EncodeWithAuth(authPlaceholder);
        if (!authFlag)
        {
            return packet;
        }

        var alg = user.AuthProtocol == SnmpV3AuthProtocol.HmacSha256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA1;
        byte[] authKey = useIndependentKeyGen
            ? LocalizeKeyIndependent(user.AuthPassphrase, engineId, alg)
            : SnmpTrapParser.LocalizeKey(user.AuthPassphrase, engineId, alg);
        byte[] fullMac = alg == HashAlgorithmName.SHA256
            ? HMACSHA256.HashData(authKey, packet)
            : HMACSHA1.HashData(authKey, packet);

        return EncodeWithAuth(fullMac[..macLen]);
    }
}

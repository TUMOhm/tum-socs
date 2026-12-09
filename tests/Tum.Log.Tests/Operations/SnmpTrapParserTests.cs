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
            ("1.3.6.1.2.1.1.3.0", null, "999"),
            ("1.3.6.1.6.3.1.1.4.1.0", "1.3.6.1.4.1.8072.2.3.0.1", null),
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
        byte[] packet = BuildV2cPacket("public", isInform: false);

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

        byte[] valid = BuildV2cPacket("public", isInform: false);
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
        byte[] vbPacket = BuildV2cPacket("public", false, tooManyVarBinds);
        Assert.False(SnmpTrapParser.TryParse(vbPacket, Peer, 162, opts).Success);

        // 2. ValueBytes > 2048
        byte[] bigValPacket = BuildV2cPacket("public", false, ("1.3.6.1.4.1.1.1", null, new string('A', SnmpTrapParser.MaxValueBytes + 1)));
        Assert.False(SnmpTrapParser.TryParse(bigValPacket, Peer, 162, opts).Success);

        // 3. OID arcs > 128
        string deepOid = "1.3." + string.Join('.', Enumerable.Repeat("1", SnmpTrapParser.MaxOidArcs));
        byte[] deepOidPacket = BuildV2cPacket("public", false, (deepOid, null, "x"));
        Assert.False(SnmpTrapParser.TryParse(deepOidPacket, Peer, 162, opts).Success);

        // 4. BER depth > 16 inside varbind value
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(Encoding.UTF8.GetBytes("public"));
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 7, true)))
            {
                writer.WriteInteger(1);
                writer.WriteInteger(0);
                writer.WriteInteger(0);
                using (writer.PushSequence())
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.3.6.1.4.1.1");
                        var scopes = new Stack<AsnWriter.Scope>();
                        for (int d = 0; d < 16; d++)
                        {
                            scopes.Push(writer.PushSequence());
                        }
                        writer.WriteInteger(42);
                        while (scopes.Count > 0)
                        {
                            scopes.Pop().Dispose();
                        }
                    }
                }
            }
        }
        Assert.False(SnmpTrapParser.TryParse(writer.Encode(), Peer, 162, opts).Success);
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
        params (string Oid, string? OidVal, string? StrVal)[] varBinds)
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
                    foreach (var (oid, oidVal, strVal) in varBinds)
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

    private static byte[] BuildV3Packet(
        SnmpV3UserOptions user,
        bool authFlag,
        bool privFlag,
        byte[] engineId,
        int engineBoots,
        int engineTime,
        string trapOid)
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
                        using (spWriter.PushSequence())
                        {
                            spWriter.WriteObjectIdentifier("1.3.6.1.6.3.1.1.4.1.0");
                            spWriter.WriteObjectIdentifier(trapOid);
                        }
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
            byte[] privKey = SnmpTrapParser.LocalizeKey(user.PrivPassphrase, engineId, hashAlg);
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
            ? (user.AuthProtocol == SnmpV3AuthProtocol.HmacSha256 ? 16 : 12)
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
        byte[] authKey = SnmpTrapParser.LocalizeKey(user.AuthPassphrase, engineId, alg);
        byte[] fullMac = alg == HashAlgorithmName.SHA256
            ? HMACSHA256.HashData(authKey, packet)
            : HMACSHA1.HashData(authKey, packet);

        return EncodeWithAuth(fullMac[..macLen]);
    }
}

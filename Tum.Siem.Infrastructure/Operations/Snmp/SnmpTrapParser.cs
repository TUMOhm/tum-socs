// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Tum.Siem.Domain.Configuration;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations.Snmp;

public readonly record struct SnmpParseResult(bool Success, TumLogEntry? Entry, string? RejectionReason)
{
    public static SnmpParseResult Ok(TumLogEntry entry) => new(true, entry, null);
    public static SnmpParseResult Fail(string reason) => new(false, null, reason);
}

internal readonly record struct SnmpUsmTimelinessInfo(byte[] EngineId, int EngineBoots, int EngineTime);

internal readonly record struct SnmpDeferredParseResult(SnmpParseResult Result, SnmpUsmTimelinessInfo? Timeliness);

/// <summary>
/// Stateless ASN.1 BER decoder for SNMPv1, SNMPv2c, and SNMPv3 (USM HMAC-SHA256 / HMAC-SHA1 + AES-128-CFB)
/// trap and inform datagrams. Uses <see cref="AsnReader"/> with zero reflection and strict bounds.
/// </summary>
public static class SnmpTrapParser
{
    public const int MaxBerDepth = 16;
    public const int MaxVarBinds = 128;
    public const int MaxOidArcs = 128;
    public const int MaxValueBytes = 2048;

    private const int UsmSecurityModel = 3;
    private const int Sha1MacLength = 12;
    private const int Sha256MacLength = 24;
    private const int LocalizedKeySeedBytes = 1_048_576;
    private const int UsmTimeWindowSeconds = 150;
    private const int MaxTrackedEnginesPerListener = 4096;

    private static readonly Asn1Tag ConstructedOctetStringTag = new(UniversalTagNumber.OctetString, isConstructed: true);
    private static readonly ConditionalWeakTable<SnmpTrapListenerOptions, EngineTimelinessTable> TimelinessTables = new();
    private static readonly ConditionalWeakTable<SnmpV3UserOptions, UserKeyCache> UserKeyCaches = new();

    private const string SysUpTimeOid = "1.3.6.1.2.1.1.3.0";
    private const string SnmpTrapOid = "1.3.6.1.6.3.1.1.4.1.0";

    private static readonly Asn1Tag TagV1TrapPdu = new(TagClass.ContextSpecific, 4, isConstructed: true);
    private static readonly Asn1Tag TagInformPdu = new(TagClass.ContextSpecific, 6, isConstructed: true);
    private static readonly Asn1Tag TagV2TrapPdu = new(TagClass.ContextSpecific, 7, isConstructed: true);

    private static readonly Asn1Tag TagIpAddress = new(TagClass.Application, 0);
    private static readonly Asn1Tag TagCounter32 = new(TagClass.Application, 1);
    private static readonly Asn1Tag TagGauge32 = new(TagClass.Application, 2);
    private static readonly Asn1Tag TagTimeTicks = new(TagClass.Application, 3);
    private static readonly Asn1Tag TagOpaque = new(TagClass.Application, 4);
    private static readonly Asn1Tag TagCounter64 = new(TagClass.Application, 6);

    private static readonly Asn1Tag TagNoSuchObject = new(TagClass.ContextSpecific, 0);
    private static readonly Asn1Tag TagNoSuchInstance = new(TagClass.ContextSpecific, 1);
    private static readonly Asn1Tag TagEndOfMibView = new(TagClass.ContextSpecific, 2);

    public static SnmpParseResult TryParse(
        ReadOnlyMemory<byte> datagram,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options)
        => TryParseCore(datagram, peer, peerPort, options, deferTimeliness: false).Result;

    internal static SnmpDeferredParseResult TryParseDeferredTimeliness(
        ReadOnlyMemory<byte> datagram,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options)
        => TryParseCore(datagram, peer, peerPort, options, deferTimeliness: true);

    private static SnmpDeferredParseResult TryParseCore(
        ReadOnlyMemory<byte> datagram,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options,
        bool deferTimeliness)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(options);

        if (datagram.IsEmpty)
        {
            return new SnmpDeferredParseResult(SnmpParseResult.Fail("Empty datagram."), null);
        }

        if (datagram.Length > options.MaxDatagramBytes)
        {
            return new SnmpDeferredParseResult(SnmpParseResult.Fail("Datagram exceeds MaxDatagramBytes."), null);
        }

        try
        {
            var root = new AsnReader(datagram, AsnEncodingRules.BER);
            var message = root.ReadSequence();
            if (root.HasData)
            {
                return new SnmpDeferredParseResult(SnmpParseResult.Fail("Trailing data after SNMP message."), null);
            }

            if (!message.TryReadInt32(out int version))
            {
                return new SnmpDeferredParseResult(SnmpParseResult.Fail("Invalid SNMP version."), null);
            }

            return version switch
            {
                0 => new SnmpDeferredParseResult(ParseV1(message, peer, peerPort, options), null),
                1 => new SnmpDeferredParseResult(ParseV2c(message, peer, peerPort, options), null),
                3 => ParseV3(datagram, message, peer, peerPort, options, deferTimeliness),
                _ => new SnmpDeferredParseResult(SnmpParseResult.Fail($"Unsupported SNMP version {version}."), null)
            };
        }
        catch (AsnContentException)
        {
            return new SnmpDeferredParseResult(SnmpParseResult.Fail("Malformed ASN.1 BER encoding."), null);
        }
        catch (CryptographicException)
        {
            return new SnmpDeferredParseResult(SnmpParseResult.Fail("SNMPv3 cryptographic failure."), null);
        }
    }

    private static SnmpParseResult ParseV1(
        AsnReader message,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options)
    {
        if (!TryAuthorizeCommunity(message, "SNMPv1", options, out string? authError))
        {
            return SnmpParseResult.Fail(authError!);
        }

        if (!message.HasData || message.PeekTag() != TagV1TrapPdu)
        {
            return SnmpParseResult.Fail("Expected SNMPv1 Trap-PDU.");
        }

        var pdu = message.ReadSequence(TagV1TrapPdu);
        if (message.HasData)
        {
            return SnmpParseResult.Fail("Trailing data after Trap-PDU.");
        }

        if (!TryReadBoundedOid(pdu, out string enterprise))
        {
            return SnmpParseResult.Fail("Invalid or oversized enterprise OID.");
        }

        if (!pdu.HasData || pdu.PeekTag() != TagIpAddress)
        {
            return SnmpParseResult.Fail("Expected agent-addr IpAddress.");
        }

        byte[] agentAddrBytes = pdu.ReadOctetString(TagIpAddress);
        if (agentAddrBytes.Length != 4)
        {
            return SnmpParseResult.Fail("Invalid agent-addr length.");
        }
        string agentAddr = new IPAddress(agentAddrBytes).ToString();

        if (!pdu.TryReadInt32(out int genericTrap) || !pdu.TryReadInt32(out int specificTrap))
        {
            return SnmpParseResult.Fail("Invalid generic-trap or specific-trap.");
        }

        if (genericTrap is < 0 or > 6)
        {
            return SnmpParseResult.Fail("Invalid SNMPv1 generic-trap value.");
        }

        if (!pdu.TryReadUInt32(out uint timeTicks, TagTimeTicks))
        {
            return SnmpParseResult.Fail("Invalid time-stamp TimeTicks.");
        }

        if (!TryReadVarBindList(pdu, depth: 3, out var varBinds, out string? vbError))
        {
            return SnmpParseResult.Fail(vbError!);
        }

        pdu.ThrowIfNotEmpty();

        string trapOid = genericTrap == 6
            ? $"{enterprise}.0.{specificTrap}"
            : $"1.3.6.1.6.3.1.1.5.{genericTrap + 1}";

        var attributes = CreateBaseAttributes(
            versionLabel: "SNMPv1",
            versionNum: "1",
            pduType: "Trap",
            trapOid: trapOid,
            sysUpTime: timeTicks.ToString(CultureInfo.InvariantCulture),
            securityLevel: null,
            peerPort: peerPort);
        attributes["snmp_enterprise"] = enterprise;
        attributes["snmp_agent_addr"] = agentAddr;
        attributes["snmp_generic_trap"] = genericTrap.ToString(CultureInfo.InvariantCulture);
        attributes["snmp_specific_trap"] = specificTrap.ToString(CultureInfo.InvariantCulture);
        AppendVarBindAttributes(attributes, varBinds);
        TumLogAttributes.SetLogSource(attributes, "tumlog", "snmp-trap", "network");

        bool isAuthFailure = genericTrap == 4;
        var entry = new TumLogEntry
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            EventName = "SNMP.Trap",
            StandardAction = "NETWORK.SNMP_TRAP",
            Category = isAuthFailure ? LogCategory.SecurityThreat : LogCategory.AuditTrail,
            Severity = isAuthFailure || genericTrap == 2 ? "Warning" : "Information",
            ApplicationName = "snmp-trap",
            ClientIp = peer.ToString(),
            UserId = null,
            PayloadSanitized = BuildSanitizedPayload("SNMPv1", "Trap", trapOid, agentAddr, varBinds),
            Attributes = TumLogAttributes.Normalize(attributes)
        };

        return SnmpParseResult.Ok(entry);
    }

    private static SnmpParseResult ParseV2c(
        AsnReader message,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options)
    {
        if (!TryAuthorizeCommunity(message, "SNMPv2c", options, out string? authError))
        {
            return SnmpParseResult.Fail(authError!);
        }

        if (!message.HasData)
        {
            return SnmpParseResult.Fail("Missing SNMPv2c PDU.");
        }

        var tag = message.PeekTag();
        if (tag != TagV2TrapPdu && tag != TagInformPdu)
        {
            return SnmpParseResult.Fail("Unsupported SNMPv2c PDU type.");
        }

        bool isInform = tag == TagInformPdu;
        var pdu = message.ReadSequence(tag);
        if (message.HasData)
        {
            return SnmpParseResult.Fail("Trailing data after SNMPv2c PDU.");
        }

        return BuildV2Entry(pdu, depth: 2, versionLabel: "SNMPv2c", versionNum: "2c", isInform, authenticatedUser: null, securityLevel: null, peer, peerPort);
    }

    private static SnmpDeferredParseResult ParseV3(
        ReadOnlyMemory<byte> datagram,
        AsnReader message,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options,
        bool deferTimeliness)
    {
        SnmpParseResult result = ParseV3Core(datagram, message, peer, peerPort, options, deferTimeliness, out SnmpUsmTimelinessInfo? timeliness);
        return new SnmpDeferredParseResult(result, result.Success ? timeliness : null);
    }

    private static SnmpParseResult ParseV3Core(
        ReadOnlyMemory<byte> datagram,
        AsnReader message,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options,
        bool deferTimeliness,
        out SnmpUsmTimelinessInfo? deferredTimeliness)
    {
        deferredTimeliness = null;
        var header = message.ReadSequence();
        if (!header.TryReadInt32(out int msgId) || msgId < 0 ||
            !header.TryReadInt32(out int msgMaxSize) || msgMaxSize < 484)
        {
            return SnmpParseResult.Fail("Invalid SNMPv3 msgGlobalData.");
        }

        if (!header.TryReadPrimitiveOctetString(out ReadOnlyMemory<byte> flagsSlice) || flagsSlice.Length != 1)
        {
            return SnmpParseResult.Fail("Invalid SNMPv3 msgFlags.");
        }

        byte flags = flagsSlice.Span[0];
        bool authFlag = (flags & 0x01) != 0;
        bool privFlag = (flags & 0x02) != 0;
        if (privFlag && !authFlag)
        {
            return SnmpParseResult.Fail("Invalid SNMPv3 msgFlags: priv without auth.");
        }

        if (!header.TryReadInt32(out int securityModel) || securityModel != UsmSecurityModel)
        {
            return SnmpParseResult.Fail("Unsupported SNMPv3 security model.");
        }
        header.ThrowIfNotEmpty();

        if (!TryReadBoundedOctetString(message, depth: 2, out ReadOnlyMemory<byte> secParamsBytes))
        {
            return SnmpParseResult.Fail("Invalid or oversized msgSecurityParameters.");
        }

        var usmOuter = new AsnReader(secParamsBytes, AsnEncodingRules.BER);
        var usm = usmOuter.ReadSequence();
        if (usmOuter.HasData)
        {
            return SnmpParseResult.Fail("Trailing data in msgSecurityParameters.");
        }

        if (!TryReadBoundedOctetString(usm, depth: 3, out ReadOnlyMemory<byte> engineId) ||
            !usm.TryReadInt32(out int engineBoots) || engineBoots < 0 ||
            !usm.TryReadInt32(out int engineTime) || engineTime < 0 ||
            !TryReadBoundedOctetString(usm, depth: 3, out ReadOnlyMemory<byte> userNameBytes) ||
            !usm.TryReadPrimitiveOctetString(out ReadOnlyMemory<byte> authParamsSlice) ||
            !TryReadBoundedOctetString(usm, depth: 3, out ReadOnlyMemory<byte> privParamsBytes))
        {
            return SnmpParseResult.Fail("Malformed USM security parameters.");
        }
        usm.ThrowIfNotEmpty();

        string userName = Encoding.UTF8.GetString(userNameBytes.Span);
        if (string.IsNullOrEmpty(userName))
        {
            return SnmpParseResult.Fail("Missing SNMPv3 username.");
        }

        SnmpV3UserOptions? user = FindV3User(options.V3Users, userName);
        if (user == null)
        {
            return SnmpParseResult.Fail("Unknown SNMPv3 user.");
        }

        if (!ValidateSecurityLevel(user, authFlag, privFlag))
        {
            return SnmpParseResult.Fail("SNMPv3 security level downgrade or protocol mismatch.");
        }

        if (authFlag)
        {
            if (engineId.IsEmpty)
            {
                return SnmpParseResult.Fail("Missing SNMPv3 msgAuthoritativeEngineID.");
            }

            if (!VerifyUsmHmac(datagram, authParamsSlice, engineId.Span, user))
            {
                return SnmpParseResult.Fail("SNMPv3 HMAC verification failed.");
            }

            if (deferTimeliness)
            {
                if (engineBoots == int.MaxValue)
                {
                    return SnmpParseResult.Fail("SNMPv3 message outside USM time window.");
                }

                deferredTimeliness = new SnmpUsmTimelinessInfo(engineId.ToArray(), engineBoots, engineTime);
            }
            else if (!CheckAndUpdateUsmTimeliness(options, engineId.Span, engineBoots, engineTime))
            {
                return SnmpParseResult.Fail("SNMPv3 message outside USM time window.");
            }
        }

        AsnReader scopedPduOuter;
        byte[]? decryptedBuffer = null;
        try
        {
            if (privFlag)
            {
                if (privParamsBytes.Length != 8)
                {
                    return SnmpParseResult.Fail("Invalid SNMPv3 msgPrivacyParameters length.");
                }

                if (!TryReadOctetStringWithMaxDepth(message, depth: 2, out ReadOnlyMemory<byte> encryptedPdu))
                {
                    return SnmpParseResult.Fail("Invalid encryptedPDU encoding.");
                }

                if (encryptedPdu.IsEmpty || encryptedPdu.Length > options.MaxDatagramBytes)
                {
                    return SnmpParseResult.Fail("Invalid encryptedPDU length.");
                }

                decryptedBuffer = DecryptAes128Cfb(
                    encryptedPdu.Span,
                    engineId.Span,
                    engineBoots,
                    engineTime,
                    privParamsBytes.Span,
                    user);

                scopedPduOuter = new AsnReader(decryptedBuffer, AsnEncodingRules.BER);
            }
            else
            {
                scopedPduOuter = message;
            }

            var scopedPdu = scopedPduOuter.ReadSequence();
            if (privFlag && scopedPduOuter.HasData)
            {
                return SnmpParseResult.Fail("Trailing data in decrypted ScopedPDU.");
            }

            if (message.HasData)
            {
                return SnmpParseResult.Fail("Trailing data after ScopedPDU.");
            }

            if (!TryReadBoundedOctetString(scopedPdu, depth: 3, out _))
            {
                return SnmpParseResult.Fail("Invalid ScopedPDU context fields.");
            }

            if (!TryReadBoundedOctetString(scopedPdu, depth: 3, out _))
            {
                return SnmpParseResult.Fail("Invalid ScopedPDU context fields.");
            }

            if (!scopedPdu.HasData)
            {
                return SnmpParseResult.Fail("Missing PDU in ScopedPDU.");
            }

            var pduTag = scopedPdu.PeekTag();
            if (pduTag != TagV2TrapPdu && pduTag != TagInformPdu)
            {
                return SnmpParseResult.Fail("Unsupported SNMPv3 PDU type.");
            }

            bool isInform = pduTag == TagInformPdu;
            var pdu = scopedPdu.ReadSequence(pduTag);
            scopedPdu.ThrowIfNotEmpty();

            string? authedUser = authFlag ? userName : null;
            string secLevelLabel = (authFlag, privFlag) switch
            {
                (true, true) => nameof(SnmpV3SecurityLevel.AuthPriv),
                (true, false) => nameof(SnmpV3SecurityLevel.AuthNoPriv),
                _ => nameof(SnmpV3SecurityLevel.NoAuthNoPriv)
            };

            return BuildV2Entry(pdu, depth: 3, versionLabel: "SNMPv3", versionNum: "3", isInform, authedUser, secLevelLabel, peer, peerPort);
        }
        finally
        {
            if (decryptedBuffer != null)
            {
                CryptographicOperations.ZeroMemory(decryptedBuffer);
            }
        }
    }

    private static SnmpParseResult BuildV2Entry(
        AsnReader pdu,
        int depth,
        string versionLabel,
        string versionNum,
        bool isInform,
        string? authenticatedUser,
        string? securityLevel,
        IPAddress peer,
        int peerPort)
    {
        for (int i = 0; i < 2; i++)
        {
            if (!pdu.TryReadInt32(out _))
            {
                return SnmpParseResult.Fail("Invalid SNMPv2/v3 PDU header.");
            }
        }

        if (!pdu.TryReadInt32(out int errorIndex) || errorIndex < 0)
        {
            return SnmpParseResult.Fail("Invalid SNMPv2/v3 PDU header.");
        }

        if (!TryReadVarBindList(pdu, depth + 1, out var varBinds, out string? vbError))
        {
            return SnmpParseResult.Fail(vbError!);
        }

        pdu.ThrowIfNotEmpty();

        if (varBinds.Count < 2 ||
            varBinds[0].Oid != SysUpTimeOid ||
            varBinds[0].Tag != TagTimeTicks ||
            varBinds[1].Oid != SnmpTrapOid ||
            varBinds[1].Tag != Asn1Tag.ObjectIdentifier)
        {
            return SnmpParseResult.Fail("Missing or invalid required SNMPv2/v3 notification VarBinds.");
        }

        string sysUpTime = varBinds[0].Value;
        string trapOid = varBinds[1].Value;

        string pduType = isInform ? "InformRequest" : "SNMPv2-Trap";
        var attributes = CreateBaseAttributes(
            versionLabel: versionLabel,
            versionNum: versionNum,
            pduType: pduType,
            trapOid: trapOid,
            sysUpTime: sysUpTime,
            securityLevel: securityLevel,
            peerPort: peerPort);
        AppendVarBindAttributes(attributes, varBinds);
        TumLogAttributes.SetLogSource(attributes, "tumlog", "snmp-trap", "network");

        var entry = new TumLogEntry
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            EventName = isInform ? "SNMP.Inform" : "SNMP.Trap",
            StandardAction = isInform ? "NETWORK.SNMP_INFORM" : "NETWORK.SNMP_TRAP",
            Category = LogCategory.AuditTrail,
            Severity = "Information",
            ApplicationName = "snmp-trap",
            ClientIp = peer.ToString(),
            UserId = authenticatedUser,
            PayloadSanitized = BuildSanitizedPayload(versionLabel, pduType, trapOid, null, varBinds),
            Attributes = TumLogAttributes.Normalize(attributes)
        };

        return SnmpParseResult.Ok(entry);
    }

    private static bool TryAuthorizeCommunity(
        AsnReader message,
        string versionLabel,
        SnmpTrapListenerOptions options,
        out string? error)
    {
        if (!TryReadBoundedOctetString(message, depth: 2, out ReadOnlyMemory<byte> communityBytes))
        {
            error = "Invalid or oversized community string.";
            return false;
        }

        if (!IsCommunityAuthorized(communityBytes.Span, options))
        {
            error = $"Unauthorized {versionLabel} community.";
            return false;
        }

        error = null;
        return true;
    }

    private static Dictionary<string, string> CreateBaseAttributes(
        string versionLabel,
        string versionNum,
        string pduType,
        string trapOid,
        string sysUpTime,
        string? securityLevel,
        int peerPort)
    {
        var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [TumLogAttributes.Protocol] = versionLabel,
            ["snmp_version"] = versionNum,
            ["snmp_pdu_type"] = pduType,
            ["snmp_trap_oid"] = trapOid,
            ["snmp_sys_uptime"] = sysUpTime
        };

        if (securityLevel != null)
        {
            attributes["snmp_security_level"] = securityLevel;
        }

        if (peerPort > 0)
        {
            attributes[TumLogAttributes.SourcePort] = peerPort.ToString(CultureInfo.InvariantCulture);
        }

        return attributes;
    }

    private static bool IsCommunityAuthorized(ReadOnlySpan<byte> community, SnmpTrapListenerOptions options)
    {
        if (options.AllowAnyCommunity)
        {
            return true;
        }

        if (options.AllowedCommunities.Count == 0)
        {
            return false;
        }

        bool matched = false;
        foreach (string allowed in options.AllowedCommunities)
        {
            if (string.IsNullOrEmpty(allowed))
            {
                continue;
            }

            byte[] allowedBytes = Encoding.UTF8.GetBytes(allowed);
            if (CryptographicOperations.FixedTimeEquals(community, allowedBytes))
            {
                matched = true;
            }
        }

        return matched;
    }

    private static SnmpV3UserOptions? FindV3User(IReadOnlyList<SnmpV3UserOptions> users, string userName)
    {
        foreach (var candidate in users)
        {
            if (string.Equals(candidate.Username, userName, StringComparison.Ordinal))
            {
                return candidate;
            }
        }

        return null;
    }

    private static bool ValidateSecurityLevel(SnmpV3UserOptions user, bool authFlag, bool privFlag)
    {
        switch (user.SecurityLevel)
        {
            case SnmpV3SecurityLevel.AuthPriv:
                if (!authFlag || !privFlag)
                {
                    return false;
                }
                break;
            case SnmpV3SecurityLevel.AuthNoPriv:
                if (!authFlag)
                {
                    return false;
                }
                if (privFlag && user.PrivProtocol == SnmpV3PrivProtocol.None)
                {
                    return false;
                }
                break;
            case SnmpV3SecurityLevel.NoAuthNoPriv:
                if (authFlag && user.AuthProtocol == SnmpV3AuthProtocol.None)
                {
                    return false;
                }
                if (privFlag && user.PrivProtocol == SnmpV3PrivProtocol.None)
                {
                    return false;
                }
                break;
            default:
                return false;
        }

        if (authFlag && (user.AuthProtocol == SnmpV3AuthProtocol.None || string.IsNullOrEmpty(user.AuthPassphrase)))
        {
            return false;
        }

        if (privFlag && (user.PrivProtocol != SnmpV3PrivProtocol.Aes128 || string.IsNullOrEmpty(user.PrivPassphrase)))
        {
            return false;
        }

        return true;
    }

    private static bool TryGetAuthAlgorithm(
        SnmpV3AuthProtocol protocol,
        out HashAlgorithmName hashAlg,
        out int macLength)
    {
        switch (protocol)
        {
            case SnmpV3AuthProtocol.HmacSha256:
                hashAlg = HashAlgorithmName.SHA256;
                macLength = Sha256MacLength;
                return true;
            case SnmpV3AuthProtocol.HmacSha1:
                hashAlg = HashAlgorithmName.SHA1;
                macLength = Sha1MacLength;
                return true;
            default:
                hashAlg = default;
                macLength = 0;
                return false;
        }
    }

    private static bool VerifyUsmHmac(
        ReadOnlyMemory<byte> datagram,
        ReadOnlyMemory<byte> authParamsSlice,
        ReadOnlySpan<byte> engineId,
        SnmpV3UserOptions user)
    {
        if (!TryGetAuthAlgorithm(user.AuthProtocol, out HashAlgorithmName hashAlg, out int macLength) ||
            authParamsSlice.Length != macLength)
        {
            return false;
        }

        if (!datagram.Span.Overlaps(authParamsSlice.Span, out int authParamOffset) ||
            authParamOffset < 0 ||
            authParamOffset + authParamsSlice.Length > datagram.Length)
        {
            return false;
        }

        byte[] rented = ArrayPool<byte>.Shared.Rent(datagram.Length);
        byte[] masterKey = GetOrComputeMasterKey(user, isAuth: true, hashAlg);
        byte[] authKey = LocalizeMasterKey(masterKey, engineId, hashAlg);
        Span<byte> computedMac = stackalloc byte[32];
        try
        {
            var packetSpan = rented.AsSpan(0, datagram.Length);
            datagram.Span.CopyTo(packetSpan);
            packetSpan.Slice(authParamOffset, authParamsSlice.Length).Clear();

            int written = hashAlg == HashAlgorithmName.SHA256
                ? HMACSHA256.HashData(authKey, packetSpan, computedMac)
                : HMACSHA1.HashData(authKey, packetSpan, computedMac); // NOSONAR: RFC 3414 SNMPv3 USM HMAC-SHA-96 legacy opt-in protocol; HMAC-SHA-256 (RFC 7860) is preferred.

            return written >= macLength &&
                   CryptographicOperations.FixedTimeEquals(computedMac[..macLength], authParamsSlice.Span);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(authKey);
            CryptographicOperations.ZeroMemory(rented.AsSpan(0, datagram.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static byte[] DecryptAes128Cfb(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> engineId,
        int engineBoots,
        int engineTime,
        ReadOnlySpan<byte> privParams,
        SnmpV3UserOptions user)
    {
        if (!TryGetAuthAlgorithm(user.AuthProtocol, out HashAlgorithmName hashAlg, out _))
        {
            throw new CryptographicException("Unsupported auth protocol for key localization.");
        }

        byte[] masterKey = GetOrComputeMasterKey(user, isAuth: false, hashAlg);
        byte[] localizedKey = LocalizeMasterKey(masterKey, engineId, hashAlg);
        Span<byte> iv = stackalloc byte[16];
        BinaryPrimitives.WriteInt32BigEndian(iv[..4], engineBoots);
        BinaryPrimitives.WriteInt32BigEndian(iv.Slice(4, 4), engineTime);
        privParams.CopyTo(iv.Slice(8, 8));

        byte[] plaintext = new byte[ciphertext.Length];
        Span<byte> keystream = stackalloc byte[16];
        try
        {
            using var aes = Aes.Create();
            aes.Key = localizedKey[..16];
            for (int offset = 0; offset < ciphertext.Length; offset += 16)
            {
                aes.EncryptEcb(iv, keystream, PaddingMode.None);
                int blockLen = Math.Min(16, ciphertext.Length - offset);
                for (int i = 0; i < blockLen; i++)
                {
                    plaintext[offset + i] = (byte)(ciphertext[offset + i] ^ keystream[i]);
                }

                if (blockLen == 16)
                {
                    ciphertext.Slice(offset, 16).CopyTo(iv);
                }
            }

            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keystream);
            CryptographicOperations.ZeroMemory(localizedKey);
        }
    }

    /// <summary>RFC 3414 / RFC 7860 password-to-key localization: Kul = H(Ku || engineID || Ku).</summary>
    internal static byte[] LocalizeKey(string passphrase, ReadOnlySpan<byte> engineId, HashAlgorithmName hashAlgorithm)
    {
        byte[] ku = ComputeMasterKey(passphrase, hashAlgorithm);
        try
        {
            return LocalizeMasterKey(ku, engineId, hashAlgorithm);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ku);
        }
    }

    private static byte[] GetOrComputeMasterKey(SnmpV3UserOptions user, bool isAuth, HashAlgorithmName hashAlgorithm)
    {
        var cache = UserKeyCaches.GetOrCreateValue(user);
        return isAuth
            ? cache.GetOrComputeAuthKey(user.AuthPassphrase, user.AuthProtocol, hashAlgorithm)
            : cache.GetOrComputePrivKey(user.PrivPassphrase, user.AuthProtocol, hashAlgorithm);
    }

    private static byte[] ComputeMasterKey(string passphrase, HashAlgorithmName hashAlgorithm)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes(passphrase);
        if (passwordBytes.Length == 0)
        {
            throw new CryptographicException("SNMPv3 passphrase cannot be empty.");
        }

        const int blockSize = 4096;
        byte[] block = ArrayPool<byte>.Shared.Rent(blockSize);
        using var hasher = IncrementalHash.CreateHash(hashAlgorithm);
        try
        {
            int filled = 0;
            while (filled < blockSize)
            {
                int copyLen = Math.Min(passwordBytes.Length, blockSize - filled);
                passwordBytes.AsSpan(0, copyLen).CopyTo(block.AsSpan(filled, copyLen));
                filled += copyLen;
            }

            // If passwordBytes doesn't evenly divide blockSize, repeat cleanly at passwordBytes boundary.
            int chunkSize = passwordBytes.Length <= blockSize
                ? blockSize - (blockSize % passwordBytes.Length)
                : blockSize;

            if (passwordBytes.Length <= blockSize)
            {
                int remaining = LocalizedKeySeedBytes;
                while (remaining > 0)
                {
                    int chunk = Math.Min(remaining, chunkSize);
                    hasher.AppendData(block.AsSpan(0, chunk));
                    remaining -= chunk;
                }
            }
            else
            {
                int remaining = LocalizedKeySeedBytes;
                while (remaining > 0)
                {
                    int chunk = Math.Min(remaining, passwordBytes.Length);
                    hasher.AppendData(passwordBytes.AsSpan(0, chunk));
                    remaining -= chunk;
                }
            }

            return hasher.GetHashAndReset();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(block.AsSpan(0, blockSize));
            ArrayPool<byte>.Shared.Return(block);
        }
    }

    private static byte[] LocalizeMasterKey(ReadOnlySpan<byte> ku, ReadOnlySpan<byte> engineId, HashAlgorithmName hashAlgorithm)
    {
        using var hasher = IncrementalHash.CreateHash(hashAlgorithm);
        hasher.AppendData(ku);
        hasher.AppendData(engineId);
        hasher.AppendData(ku);
        return hasher.GetHashAndReset();
    }

    internal static bool CheckAndUpdateUsmTimeliness(
        SnmpTrapListenerOptions options,
        ReadOnlySpan<byte> engineId,
        int engineBoots,
        int engineTime,
        long? nowSecondsOverride = null)
    {
        if (engineBoots == int.MaxValue)
        {
            return false;
        }

        var table = TimelinessTables.GetOrCreateValue(options);
        long nowSeconds = nowSecondsOverride ?? (Stopwatch.GetTimestamp() / Stopwatch.Frequency);
        return table.CheckAndUpdate(Convert.ToHexString(engineId), engineBoots, engineTime, nowSeconds);
    }

    private readonly record struct SnmpVarBind(string Oid, Asn1Tag Tag, string Value);

    private sealed class UserKeyCache
    {
        private readonly object _gate = new();
        private string? _authPassphrase;
        private SnmpV3AuthProtocol _authProtocol;
        private byte[]? _authKu;
        private string? _privPassphrase;
        private SnmpV3AuthProtocol _privAuthProtocol;
        private byte[]? _privKu;

        public byte[] GetOrComputeAuthKey(string passphrase, SnmpV3AuthProtocol protocol, HashAlgorithmName hashAlg)
        {
            lock (_gate)
            {
                if (_authKu != null &&
                    _authProtocol == protocol &&
                    string.Equals(_authPassphrase, passphrase, StringComparison.Ordinal))
                {
                    return _authKu;
                }

                _authKu = ComputeMasterKey(passphrase, hashAlg);
                _authPassphrase = passphrase;
                _authProtocol = protocol;
                return _authKu;
            }
        }

        public byte[] GetOrComputePrivKey(string passphrase, SnmpV3AuthProtocol protocol, HashAlgorithmName hashAlg)
        {
            lock (_gate)
            {
                if (_privKu != null &&
                    _privAuthProtocol == protocol &&
                    string.Equals(_privPassphrase, passphrase, StringComparison.Ordinal))
                {
                    return _privKu;
                }

                _privKu = ComputeMasterKey(passphrase, hashAlg);
                _privPassphrase = passphrase;
                _privAuthProtocol = protocol;
                return _privKu;
            }
        }
    }

    private sealed class EngineTimelinessTable
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, (int Boots, int Time, long RecordedAtSeconds)> _engines = new(StringComparer.Ordinal);
        private readonly Queue<string> _insertionOrder = new();

        public bool CheckAndUpdate(string engineKey, int msgBoots, int msgTime, long nowSeconds)
        {
            lock (_gate)
            {
                if (_engines.TryGetValue(engineKey, out var state))
                {
                    if (msgBoots < state.Boots)
                    {
                        return false;
                    }

                    if (msgBoots > state.Boots || (msgBoots == state.Boots && msgTime > state.Time))
                    {
                        _engines[engineKey] = (msgBoots, msgTime, nowSeconds);
                        return true;
                    }

                    long elapsed = Math.Max(0, nowSeconds - state.RecordedAtSeconds);
                    long projectedTime = state.Time + elapsed;

                    if (msgBoots == state.Boots && msgTime < projectedTime - UsmTimeWindowSeconds)
                    {
                        return false;
                    }

                    return true;
                }

                if (_engines.Count >= MaxTrackedEnginesPerListener && _insertionOrder.TryDequeue(out string? oldest))
                {
                    _engines.Remove(oldest);
                }

                _engines[engineKey] = (msgBoots, msgTime, nowSeconds);
                _insertionOrder.Enqueue(engineKey);
                return true;
            }
        }
    }

    private static bool TryReadVarBindList(
        AsnReader pdu,
        int depth,
        out List<SnmpVarBind> varBinds,
        out string? error)
    {
        varBinds = new List<SnmpVarBind>();
        if (depth > MaxBerDepth)
        {
            error = "BER nesting depth exceeds MaxBerDepth.";
            return false;
        }

        var list = pdu.ReadSequence();
        while (list.HasData)
        {
            if (varBinds.Count >= MaxVarBinds)
            {
                error = "VarBind count exceeds MaxVarBinds.";
                return false;
            }

            if (depth + 1 > MaxBerDepth)
            {
                error = "BER nesting depth exceeds MaxBerDepth.";
                return false;
            }

            var vb = list.ReadSequence();
            if (!TryReadBoundedOid(vb, out string oid))
            {
                error = "OID arc count exceeds MaxOidArcs.";
                return false;
            }

            if (!vb.HasData)
            {
                error = "Missing VarBind value.";
                return false;
            }

            var valueTag = vb.PeekTag();
            if (!TryReadBerValue(vb, depth + 2, out string value, out error))
            {
                return false;
            }

            vb.ThrowIfNotEmpty();
            varBinds.Add(new SnmpVarBind(oid, valueTag, value));
        }

        error = null;
        return true;
    }

    private static bool TryReadBerValue(
        AsnReader reader,
        int depth,
        out string value,
        out string? error)
    {
        if (depth > MaxBerDepth)
        {
            value = string.Empty;
            error = "BER nesting depth exceeds MaxBerDepth.";
            return false;
        }

        if (!reader.HasData)
        {
            value = string.Empty;
            error = "Missing VarBind value.";
            return false;
        }

        var tag = reader.PeekTag();
        if (tag == Asn1Tag.Integer)
        {
            if (reader.PeekContentBytes().Length > MaxValueBytes)
            {
                value = string.Empty;
                error = "VarBind INTEGER exceeds MaxValueBytes.";
                return false;
            }

            if (reader.TryReadInt64(out long intVal))
            {
                value = intVal.ToString(CultureInfo.InvariantCulture);
            }
            else
            {
                var bigInt = reader.ReadInteger();
                value = bigInt.ToString(CultureInfo.InvariantCulture);
            }
            error = null;
            return true;
        }

        if (tag == Asn1Tag.PrimitiveOctetString || tag == ConstructedOctetStringTag)
        {
            if (!TryReadBoundedOctetString(reader, depth, out ReadOnlyMemory<byte> octets))
            {
                value = string.Empty;
                error = "VarBind OCTET STRING exceeds MaxValueBytes or MaxBerDepth.";
                return false;
            }

            value = FormatOctetString(octets.Span);
            error = null;
            return true;
        }

        if (tag == Asn1Tag.Null)
        {
            reader.ReadNull();
            value = string.Empty;
            error = null;
            return true;
        }

        if (tag == Asn1Tag.ObjectIdentifier)
        {
            if (!TryReadBoundedOid(reader, out string oidVal))
            {
                value = string.Empty;
                error = "OID arc count exceeds MaxOidArcs.";
                return false;
            }

            value = oidVal;
            error = null;
            return true;
        }

        if (tag == TagIpAddress)
        {
            byte[] ipBytes = reader.ReadOctetString(TagIpAddress);
            if (ipBytes.Length != 4)
            {
                value = string.Empty;
                error = "Invalid IpAddress length.";
                return false;
            }

            value = new IPAddress(ipBytes).ToString();
            error = null;
            return true;
        }

        if (tag == TagCounter32 || tag == TagGauge32 || tag == TagTimeTicks)
        {
            if (!reader.TryReadUInt32(out uint u32, tag))
            {
                value = string.Empty;
                error = "Invalid 32-bit unsigned SNMP value.";
                return false;
            }

            value = u32.ToString(CultureInfo.InvariantCulture);
            error = null;
            return true;
        }

        if (tag == TagCounter64)
        {
            if (!reader.TryReadUInt64(out ulong u64, TagCounter64))
            {
                value = string.Empty;
                error = "Invalid Counter64 value.";
                return false;
            }

            value = u64.ToString(CultureInfo.InvariantCulture);
            error = null;
            return true;
        }

        if (tag == TagOpaque)
        {
            byte[] opaque = reader.ReadOctetString(TagOpaque);
            if (opaque.Length > MaxValueBytes)
            {
                value = string.Empty;
                error = "VarBind Opaque exceeds MaxValueBytes.";
                return false;
            }

            value = Convert.ToHexString(opaque);
            error = null;
            return true;
        }

        if (tag == TagNoSuchObject)
        {
            reader.ReadEncodedValue();
            value = "noSuchObject";
            error = null;
            return true;
        }

        if (tag == TagNoSuchInstance)
        {
            reader.ReadEncodedValue();
            value = "noSuchInstance";
            error = null;
            return true;
        }

        if (tag == TagEndOfMibView)
        {
            reader.ReadEncodedValue();
            value = "endOfMibView";
            error = null;
            return true;
        }

        if (tag.IsConstructed)
        {
            if (tag.TagClass == TagClass.Universal && tag != Asn1Tag.Sequence)
            {
                value = string.Empty;
                error = $"Unsupported constructed ASN.1 tag {tag}.";
                return false;
            }

            if (reader.PeekContentBytes().Length > MaxValueBytes)
            {
                value = string.Empty;
                error = "VarBind constructed value exceeds MaxValueBytes.";
                return false;
            }

            var nested = reader.ReadSequence(tag);
            var parts = new List<string>();
            int totalFormattedLength = 0;
            while (nested.HasData)
            {
                if (!TryReadBerValue(nested, depth + 1, out string part, out error))
                {
                    value = string.Empty;
                    return false;
                }

                totalFormattedLength += (parts.Count > 0 ? 1 : 0) + part.Length;
                if (totalFormattedLength > MaxValueBytes)
                {
                    value = string.Empty;
                    error = "VarBind constructed value exceeds MaxValueBytes.";
                    return false;
                }

                parts.Add(part);
            }

            value = string.Join(",", parts);
            error = null;
            return true;
        }

        ReadOnlyMemory<byte> raw = reader.ReadEncodedValue();
        if (raw.Length > MaxValueBytes)
        {
            value = string.Empty;
            error = "VarBind value exceeds MaxValueBytes.";
            return false;
        }

        value = Convert.ToHexString(raw.Span);
        error = null;
        return true;
    }

    private static bool TryReadBoundedOctetString(AsnReader reader, int depth, out ReadOnlyMemory<byte> value)
    {
        if (!TryReadOctetStringWithMaxDepth(reader, depth, out value))
        {
            return false;
        }

        if (value.Length > MaxValueBytes)
        {
            value = default;
            return false;
        }

        return true;
    }

    private static bool TryReadOctetStringWithMaxDepth(AsnReader reader, int depth, out ReadOnlyMemory<byte> value)
    {
        if (reader.TryReadPrimitiveOctetString(out value))
        {
            return true;
        }

        if (!ValidateConstructedOctetStringDepth(reader.PeekEncodedValue(), depth))
        {
            value = default;
            return false;
        }

        value = reader.ReadOctetString();
        return true;
    }

    private static bool ValidateConstructedOctetStringDepth(ReadOnlyMemory<byte> encodedValue, int depth)
    {
        if (depth > MaxBerDepth)
        {
            return false;
        }

        Asn1Tag tag = AsnDecoder.ReadEncodedValue(
            encodedValue.Span,
            AsnEncodingRules.BER,
            out int contentOffset,
            out int contentLength,
            out _);

        if (tag != ConstructedOctetStringTag)
        {
            return false;
        }

        var inner = new AsnReader(encodedValue.Slice(contentOffset, contentLength), AsnEncodingRules.BER);
        while (inner.HasData)
        {
            var childTag = inner.PeekTag();
            if (childTag == Asn1Tag.PrimitiveOctetString)
            {
                if (depth + 1 > MaxBerDepth)
                {
                    return false;
                }
                inner.ReadEncodedValue();
            }
            else if (childTag == ConstructedOctetStringTag)
            {
                if (!ValidateConstructedOctetStringDepth(inner.ReadEncodedValue(), depth + 1))
                {
                    return false;
                }
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryReadBoundedOid(AsnReader reader, out string oid)
    {
        oid = reader.ReadObjectIdentifier();
        int arcs = 1;
        foreach (char c in oid)
        {
            if (c == '.')
            {
                arcs++;
                if (arcs > MaxOidArcs)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static string FormatOctetString(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return string.Empty;
        }

        foreach (byte b in bytes)
        {
            if (b is < 0x20 or > 0x7E && b is not (byte)'\t' and not (byte)'\n' and not (byte)'\r')
            {
                return Convert.ToHexString(bytes);
            }
        }

        return Encoding.ASCII.GetString(bytes);
    }

    private static void AppendVarBindAttributes(
        Dictionary<string, string> attributes,
        IReadOnlyList<SnmpVarBind> varBinds)
    {
        for (int i = 0; i < varBinds.Count; i++)
        {
            var vb = varBinds[i];
            if (vb.Oid is SnmpTrapOid or SysUpTimeOid)
            {
                continue;
            }

            string key = $"vb_{vb.Oid}";
            if (key.Length > TumLogAttributes.MaxKeyLength)
            {
                key = $"vb_{i}";
            }

            if (!string.IsNullOrEmpty(vb.Value))
            {
                attributes.TryAdd(key, vb.Value);
            }
        }
    }

    private static string BuildSanitizedPayload(
        string version,
        string pduType,
        string trapOid,
        string? agentAddr,
        IReadOnlyList<SnmpVarBind> varBinds)
    {
        var sb = new StringBuilder(128);
        sb.Append(version).Append(' ').Append(pduType).Append(" oid=").Append(trapOid);
        if (!string.IsNullOrEmpty(agentAddr))
        {
            sb.Append(" agent=").Append(agentAddr);
        }

        int shown = 0;
        foreach (var vb in varBinds)
        {
            if (vb.Oid is SnmpTrapOid or SysUpTimeOid)
            {
                continue;
            }

            if (shown >= 16)
            {
                sb.Append(" ...(+").Append(varBinds.Count - shown).Append(')');
                break;
            }

            sb.Append(' ').Append(vb.Oid).Append('=').Append(vb.Value);
            shown++;
        }

        return sb.ToString();
    }
}

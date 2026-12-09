// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers;
using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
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
    private const int Sha256MacLength = 16;
    private const int LocalizedKeySeedBytes = 1_048_576;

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
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(options);

        if (datagram.IsEmpty)
        {
            return SnmpParseResult.Fail("Empty datagram.");
        }

        if (datagram.Length > options.MaxDatagramBytes)
        {
            return SnmpParseResult.Fail("Datagram exceeds MaxDatagramBytes.");
        }

        try
        {
            var root = new AsnReader(datagram, AsnEncodingRules.BER);
            var message = root.ReadSequence();
            if (root.HasData)
            {
                return SnmpParseResult.Fail("Trailing data after SNMP message.");
            }

            if (!message.TryReadInt32(out int version))
            {
                return SnmpParseResult.Fail("Invalid SNMP version.");
            }

            return version switch
            {
                0 => ParseV1(message, peer, peerPort, options),
                1 => ParseV2c(message, peer, peerPort, options),
                3 => ParseV3(datagram, message, peer, peerPort, options),
                _ => SnmpParseResult.Fail($"Unsupported SNMP version {version}.")
            };
        }
        catch (AsnContentException)
        {
            return SnmpParseResult.Fail("Malformed ASN.1 BER encoding.");
        }
        catch (CryptographicException)
        {
            return SnmpParseResult.Fail("SNMPv3 cryptographic failure.");
        }
    }

    private static SnmpParseResult ParseV1(
        AsnReader message,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options)
    {
        if (!TryReadBoundedOctetString(message, out ReadOnlyMemory<byte> communityBytes))
        {
            return SnmpParseResult.Fail("Invalid or oversized community string.");
        }

        if (!IsCommunityAuthorized(communityBytes.Span, options))
        {
            return SnmpParseResult.Fail("Unauthorized SNMPv1 community.");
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

        var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [TumLogAttributes.Protocol] = "SNMPv1",
            ["snmp_version"] = "1",
            ["snmp_pdu_type"] = "Trap",
            ["snmp_enterprise"] = enterprise,
            ["snmp_agent_addr"] = agentAddr,
            ["snmp_generic_trap"] = genericTrap.ToString(),
            ["snmp_specific_trap"] = specificTrap.ToString(),
            ["snmp_trap_oid"] = trapOid,
            ["snmp_sys_uptime"] = timeTicks.ToString()
        };
        if (peerPort > 0)
        {
            attributes[TumLogAttributes.SourcePort] = peerPort.ToString();
        }
        AppendVarBindAttributes(attributes, varBinds);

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
        if (!TryReadBoundedOctetString(message, out ReadOnlyMemory<byte> communityBytes))
        {
            return SnmpParseResult.Fail("Invalid or oversized community string.");
        }

        if (!IsCommunityAuthorized(communityBytes.Span, options))
        {
            return SnmpParseResult.Fail("Unauthorized SNMPv2c community.");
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

    private static SnmpParseResult ParseV3(
        ReadOnlyMemory<byte> datagram,
        AsnReader message,
        IPAddress peer,
        int peerPort,
        SnmpTrapListenerOptions options)
    {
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

        if (!TryReadBoundedOctetString(message, out ReadOnlyMemory<byte> secParamsBytes))
        {
            return SnmpParseResult.Fail("Invalid or oversized msgSecurityParameters.");
        }

        var usmOuter = new AsnReader(secParamsBytes, AsnEncodingRules.BER);
        var usm = usmOuter.ReadSequence();
        if (usmOuter.HasData)
        {
            return SnmpParseResult.Fail("Trailing data in msgSecurityParameters.");
        }

        if (!TryReadBoundedOctetString(usm, out ReadOnlyMemory<byte> engineId) ||
            !usm.TryReadInt32(out int engineBoots) || engineBoots < 0 ||
            !usm.TryReadInt32(out int engineTime) || engineTime < 0 ||
            !TryReadBoundedOctetString(usm, out ReadOnlyMemory<byte> userNameBytes) ||
            !usm.TryReadPrimitiveOctetString(out ReadOnlyMemory<byte> authParamsSlice) ||
            !TryReadBoundedOctetString(usm, out ReadOnlyMemory<byte> privParamsBytes))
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

        if (authFlag && !VerifyUsmHmac(datagram, authParamsSlice, engineId.Span, user))
        {
            return SnmpParseResult.Fail("SNMPv3 HMAC verification failed.");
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

                if (!message.TryReadPrimitiveOctetString(out ReadOnlyMemory<byte> encryptedPdu))
                {
                    encryptedPdu = message.ReadOctetString();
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

            if (!privFlag && message.HasData)
            {
                return SnmpParseResult.Fail("Trailing data after ScopedPDU.");
            }

            if (!TryReadBoundedOctetString(scopedPdu, out _) ||
                !TryReadBoundedOctetString(scopedPdu, out _))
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
        if (!pdu.TryReadInt32(out _) ||
            !pdu.TryReadInt32(out _) ||
            !pdu.TryReadInt32(out _))
        {
            return SnmpParseResult.Fail("Invalid SNMPv2/v3 PDU header.");
        }

        if (!TryReadVarBindList(pdu, depth + 1, out var varBinds, out string? vbError))
        {
            return SnmpParseResult.Fail(vbError!);
        }

        pdu.ThrowIfNotEmpty();

        string? trapOid = null;
        string? sysUpTime = null;
        foreach (var (oid, value) in varBinds)
        {
            if (oid == SnmpTrapOid && trapOid == null)
            {
                trapOid = value;
            }
            else if (oid == SysUpTimeOid && sysUpTime == null)
            {
                sysUpTime = value;
            }
        }

        string pduType = isInform ? "InformRequest" : "SNMPv2-Trap";
        var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [TumLogAttributes.Protocol] = versionLabel,
            ["snmp_version"] = versionNum,
            ["snmp_pdu_type"] = pduType
        };
        if (trapOid != null)
        {
            attributes["snmp_trap_oid"] = trapOid;
        }
        if (sysUpTime != null)
        {
            attributes["snmp_sys_uptime"] = sysUpTime;
        }
        if (securityLevel != null)
        {
            attributes["snmp_security_level"] = securityLevel;
        }
        if (peerPort > 0)
        {
            attributes[TumLogAttributes.SourcePort] = peerPort.ToString();
        }
        AppendVarBindAttributes(attributes, varBinds);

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
            PayloadSanitized = BuildSanitizedPayload(versionLabel, pduType, trapOid ?? "unknown", null, varBinds),
            Attributes = TumLogAttributes.Normalize(attributes)
        };

        return SnmpParseResult.Ok(entry);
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

    private static bool VerifyUsmHmac(
        ReadOnlyMemory<byte> datagram,
        ReadOnlyMemory<byte> authParamsSlice,
        ReadOnlySpan<byte> engineId,
        SnmpV3UserOptions user)
    {
        (HashAlgorithmName hashAlg, int macLength) = user.AuthProtocol switch
        {
            SnmpV3AuthProtocol.HmacSha256 => (HashAlgorithmName.SHA256, Sha256MacLength),
            SnmpV3AuthProtocol.HmacSha1 => (HashAlgorithmName.SHA1, Sha1MacLength),
            _ => default
        };

        if (macLength == 0 || authParamsSlice.Length != macLength)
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
        byte[] authKey = LocalizeKey(user.AuthPassphrase, engineId, hashAlg);
        Span<byte> computedMac = stackalloc byte[32];
        try
        {
            var packetSpan = rented.AsSpan(0, datagram.Length);
            datagram.Span.CopyTo(packetSpan);
            packetSpan.Slice(authParamOffset, authParamsSlice.Length).Clear();

            int written = hashAlg == HashAlgorithmName.SHA256
                ? HMACSHA256.HashData(authKey, packetSpan, computedMac)
                : HMACSHA1.HashData(authKey, packetSpan, computedMac);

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
        HashAlgorithmName hashAlg = user.AuthProtocol switch
        {
            SnmpV3AuthProtocol.HmacSha256 => HashAlgorithmName.SHA256,
            SnmpV3AuthProtocol.HmacSha1 => HashAlgorithmName.SHA1,
            _ => throw new CryptographicException("Unsupported auth protocol for key localization.")
        };

        byte[] localizedKey = LocalizeKey(user.PrivPassphrase, engineId, hashAlg);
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
        byte[] passwordBytes = Encoding.UTF8.GetBytes(passphrase);
        using var hasher = IncrementalHash.CreateHash(hashAlgorithm);
        try
        {
            int remaining = LocalizedKeySeedBytes;
            while (remaining > 0)
            {
                int chunk = Math.Min(remaining, passwordBytes.Length);
                hasher.AppendData(passwordBytes.AsSpan(0, chunk));
                remaining -= chunk;
            }

            byte[] ku = hasher.GetHashAndReset();
            try
            {
                hasher.AppendData(ku);
                hasher.AppendData(engineId);
                hasher.AppendData(ku);
                return hasher.GetHashAndReset();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ku);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static bool TryReadVarBindList(
        AsnReader pdu,
        int depth,
        out List<(string Oid, string Value)> varBinds,
        out string? error)
    {
        varBinds = new List<(string Oid, string Value)>();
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

            if (!TryReadBerValue(vb, depth + 2, out string value, out error))
            {
                return false;
            }

            vb.ThrowIfNotEmpty();
            varBinds.Add((oid, value));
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
            if (reader.TryReadInt64(out long intVal))
            {
                value = intVal.ToString();
            }
            else
            {
                var bigInt = reader.ReadInteger();
                value = bigInt.ToString();
            }
            error = null;
            return true;
        }

        if (tag == Asn1Tag.PrimitiveOctetString || tag == new Asn1Tag(UniversalTagNumber.OctetString, isConstructed: true))
        {
            if (!TryReadBoundedOctetString(reader, out ReadOnlyMemory<byte> octets))
            {
                value = string.Empty;
                error = "VarBind OCTET STRING exceeds MaxValueBytes.";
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

            value = u32.ToString();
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

            value = u64.ToString();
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
            var nested = reader.ReadSequence(tag);
            var parts = new List<string>();
            while (nested.HasData)
            {
                if (!TryReadBerValue(nested, depth + 1, out string part, out error))
                {
                    value = string.Empty;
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

    private static bool TryReadBoundedOctetString(AsnReader reader, out ReadOnlyMemory<byte> value)
    {
        if (reader.TryReadPrimitiveOctetString(out value))
        {
            return value.Length <= MaxValueBytes;
        }

        byte[] bytes = reader.ReadOctetString();
        if (bytes.Length > MaxValueBytes)
        {
            value = default;
            return false;
        }

        value = bytes;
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
        IReadOnlyList<(string Oid, string Value)> varBinds)
    {
        for (int i = 0; i < varBinds.Count; i++)
        {
            var (oid, val) = varBinds[i];
            if (oid is SnmpTrapOid or SysUpTimeOid)
            {
                continue;
            }

            string key = $"vb_{oid}";
            if (key.Length > TumLogAttributes.MaxKeyLength)
            {
                key = $"vb_{i}";
            }

            if (!string.IsNullOrEmpty(val))
            {
                attributes.TryAdd(key, val);
            }
        }
    }

    private static string BuildSanitizedPayload(
        string version,
        string pduType,
        string trapOid,
        string? agentAddr,
        IReadOnlyList<(string Oid, string Value)> varBinds)
    {
        var sb = new StringBuilder(128);
        sb.Append(version).Append(' ').Append(pduType).Append(" oid=").Append(trapOid);
        if (!string.IsNullOrEmpty(agentAddr))
        {
            sb.Append(" agent=").Append(agentAddr);
        }

        int shown = 0;
        foreach (var (oid, val) in varBinds)
        {
            if (oid is SnmpTrapOid or SysUpTimeOid)
            {
                continue;
            }

            if (shown >= 16)
            {
                sb.Append(" ...(+").Append(varBinds.Count - shown).Append(')');
                break;
            }

            sb.Append(' ').Append(oid).Append('=').Append(val);
            shown++;
        }

        return sb.ToString();
    }
}

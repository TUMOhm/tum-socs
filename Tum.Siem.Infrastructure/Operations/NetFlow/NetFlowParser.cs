// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;
using Tum.Siem.Domain.Configuration;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations.NetFlow;

/// <summary>
/// Structured outcome of parsing a NetFlow v5, NetFlow v9, or IPFIX (v10) UDP datagram.
/// </summary>
public sealed record NetFlowParseResult(
    bool Success,
    ushort Version,
    IReadOnlyList<TumLogEntry> Entries,
    string? ErrorCode = null,
    string? ErrorMessage = null);

/// <summary>
/// Field descriptor stored in a cached NetFlow v9 or IPFIX template.
/// </summary>
public readonly record struct NetFlowTemplateField(
    ushort FieldId,
    ushort Length,
    uint EnterpriseNumber = 0,
    bool IsEnterprise = false,
    bool IsScope = false);

/// <summary>
/// Cached NetFlow v9 or IPFIX template definition.
/// </summary>
public sealed class NetFlowTemplate
{
    public NetFlowTemplate(
        ushort templateId,
        bool isOptionsTemplate,
        ushort scopeFieldCount,
        IReadOnlyList<NetFlowTemplateField> fields)
    {
        TemplateId = templateId;
        IsOptionsTemplate = isOptionsTemplate;
        ScopeFieldCount = scopeFieldCount;
        Fields = fields;

        int minLen = 0;
        bool hasVariable = false;
        for (int i = 0; i < fields.Count; i++)
        {
            if (fields[i].Length == NetFlowParser.VariableLengthMarker)
            {
                hasVariable = true;
                minLen += 1; // At least the 1-byte length prefix
            }
            else
            {
                minLen += fields[i].Length;
            }
        }

        MinimumRecordLength = minLen;
        HasVariableLengthField = hasVariable;
    }

    public ushort TemplateId { get; }
    public bool IsOptionsTemplate { get; }
    public ushort ScopeFieldCount { get; }
    public IReadOnlyList<NetFlowTemplateField> Fields { get; }
    public int MinimumRecordLength { get; }
    public bool HasVariableLengthField { get; }
}

/// <summary>
/// Thread-safe, LRU-bounded, TTL-expiring cache for NetFlow v9 and IPFIX templates keyed by
/// exporter IP, protocol version, observation domain / source ID, and template ID.
/// </summary>
public sealed class NetFlowTemplateCache
{
    private readonly record struct TemplateCacheKey(
        IPAddress ExporterIp,
        int ExporterPort,
        ushort Version,
        uint DomainId,
        ushort TemplateId);

    private sealed class CacheEntry
    {
        public required TemplateCacheKey Key { get; init; }
        public long Id { get; init; }
        public required NetFlowTemplate Template { get; set; }
        public required DateTimeOffset ExpiresAtUtc { get; set; }
    }

    private readonly object _gate = new();
    private readonly Dictionary<TemplateCacheKey, LinkedListNode<CacheEntry>> _entries = new();
    private readonly LinkedList<CacheEntry> _lru = new();
    // Id breaks ties when multiple entries expire at the same time.
    private long _nextId;
    private readonly SortedSet<CacheEntry> _expiration = new(Comparer<CacheEntry>.Create((a, b) =>
    {
        int order = a.ExpiresAtUtc.CompareTo(b.ExpiresAtUtc);
        return order != 0 ? order : a.Id.CompareTo(b.Id);
    }));
    private readonly TimeProvider _timeProvider;

    public NetFlowTemplateCache(
        int maxEntries = 4096,
        int maxFields = 64,
        int templateTimeoutSeconds = 1800,
        TimeProvider? timeProvider = null)
    {
        MaxEntries = Math.Max(1, maxEntries);
        MaxFields = Math.Max(1, maxFields);
        TemplateTimeoutSeconds = Math.Max(1, templateTimeoutSeconds);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public NetFlowTemplateCache(NetFlowListenerOptions options, TimeProvider? timeProvider = null)
        : this(
            (options ?? throw new ArgumentNullException(nameof(options))).MaxTemplateCacheEntries,
            options.MaxTemplateFields,
            options.TemplateTimeoutSeconds,
            timeProvider)
    {
    }

    public int MaxEntries { get; }
    public int MaxFields { get; }
    public int TemplateTimeoutSeconds { get; }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count;
            }
        }
    }

    public bool TryGet(
        IPAddress exporterIp,
        ushort version,
        uint domainId,
        ushort templateId,
        out NetFlowTemplate? template, int exporterPort = 0)
    {
        var key = CreateKey(exporterIp, version, domainId, templateId, exporterPort);
        var now = _timeProvider.GetUtcNow();

        lock (_gate)
        {
            if (!_entries.TryGetValue(key, out var node))
            {
                template = null;
                return false;
            }

            if (now >= node.Value.ExpiresAtUtc)
            {
                RemoveNodeLocked(node);
                template = null;
                return false;
            }

            _lru.Remove(node);
            _lru.AddFirst(node);
            template = node.Value.Template;
            return true;
        }
    }

    public void Set(IPAddress exporterIp, ushort version, uint domainId, NetFlowTemplate template, int exporterPort = 0)
    {
        ArgumentNullException.ThrowIfNull(template);

        var key = CreateKey(exporterIp, version, domainId, template.TemplateId, exporterPort);
        var now = _timeProvider.GetUtcNow();
        var expiresAt = now.AddSeconds(TemplateTimeoutSeconds);

        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var existing))
            {
                _expiration.Remove(existing.Value);
                existing.Value.Template = template;
                existing.Value.ExpiresAtUtc = expiresAt;
                _expiration.Add(existing.Value);
                _lru.Remove(existing);
                _lru.AddFirst(existing);
                return;
            }

            EvictIfNeededLocked(now);

            var entry = new CacheEntry
            {
                Id = _nextId++,
                Key = key,
                Template = template,
                ExpiresAtUtc = expiresAt
            };
            var node = new LinkedListNode<CacheEntry>(entry);
            _lru.AddFirst(node);
            _entries[key] = node;
            _expiration.Add(entry);
        }
    }

    public bool Remove(IPAddress exporterIp, ushort version, uint domainId, ushort templateId, int exporterPort = 0)
    {
        var key = CreateKey(exporterIp, version, domainId, templateId, exporterPort);
        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var node))
            {
                RemoveNodeLocked(node);
                return true;
            }

            return false;
        }
    }

    public void RemoveDomain(IPAddress exporterIp, ushort version, uint domainId, int exporterPort = 0)
    {
        var normalized = NormalizeIp(exporterIp);
        lock (_gate)
        {
            var current = _lru.First;
            while (current is not null)
            {
                var next = current.Next;
                if (current.Value.Key.Version == version &&
                    current.Value.Key.ExporterPort == (version == 10 ? exporterPort : 0) &&
                    current.Value.Key.DomainId == domainId &&
                    current.Value.Key.ExporterIp.Equals(normalized))
                {
                    RemoveNodeLocked(current);
                }

                current = next;
            }
        }
    }

    private void EvictIfNeededLocked(DateTimeOffset now)
    {
        if (_entries.Count < MaxEntries)
        {
            return;
        }

        var oldest = _expiration.Min!;
        RemoveNodeLocked(now >= oldest.ExpiresAtUtc ? _entries[oldest.Key] : _lru.Last!);
    }

    private void RemoveNodeLocked(LinkedListNode<CacheEntry> node)
    {
        _lru.Remove(node);
        _entries.Remove(node.Value.Key);
        _expiration.Remove(node.Value);
    }

    private static TemplateCacheKey CreateKey(IPAddress exporterIp, ushort version, uint domainId, ushort templateId, int exporterPort = 0)
        => new(NormalizeIp(exporterIp), version == 10 ? exporterPort : 0, version, domainId, templateId);

    private static IPAddress NormalizeIp(IPAddress ip)
        => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
}

/// <summary>
/// Zero-reflection, AOT-safe parser for NetFlow v5, NetFlow v9 (RFC 3954), and IPFIX v10 (RFC 7011).
/// </summary>
public static class NetFlowParser
{
    internal const ushort VariableLengthMarker = 65535;

    private const ushort Version5 = 5;
    private const ushort Version9 = 9;
    private const ushort Version10 = 10;

    private const int V5HeaderBytes = 24;
    private const int V5RecordBytes = 48;
    private const int V9HeaderBytes = 20;
    private const int IpfixHeaderBytes = 16;
    private const int FlowSetHeaderBytes = 4;

    private const ushort V9TemplateFlowSetId = 0;
    private const ushort V9OptionsTemplateFlowSetId = 1;
    private const ushort IpfixTemplateSetId = 2;
    private const ushort IpfixOptionsTemplateSetId = 3;
    private const ushort MinDataSetId = 256;

    // Standard IANA NetFlow v9 / IPFIX Information Element IDs (RFC 5102 / RFC 7012)
    private const ushort IeOctetDeltaCount = 1;
    private const ushort IePacketDeltaCount = 2;
    private const ushort IeProtocolIdentifier = 4;
    private const ushort IeTcpControlBits = 6;
    private const ushort IeSourceTransportPort = 7;
    private const ushort IeSourceIpv4Address = 8;
    private const ushort IeDestinationTransportPort = 11;
    private const ushort IeDestinationIpv4Address = 12;
    private const ushort IeSourceIpv6Address = 27;
    private const ushort IeDestinationIpv6Address = 28;
    private const ushort IeInterfaceName = 82;
    private const ushort IeOctetTotalCount = 85;
    private const ushort IePacketTotalCount = 86;
    private const ushort IeApplicationName = 96;
    private const ushort IeFlowStartSeconds = 150;
    private const ushort IeFlowEndSeconds = 151;
    private const ushort IeFlowStartMilliseconds = 152;
    private const ushort IeFlowEndMilliseconds = 153;
    private const ushort IeInitiatorOctets = 231;
    private const ushort IeResponderOctets = 232;

    private const int MaxVariableFieldBytes = 4096;

    public static NetFlowParseResult Parse(
        ReadOnlySpan<byte> datagram,
        IPAddress exporterAddress,
        NetFlowTemplateCache templateCache,
        NetFlowListenerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return Parse(
            datagram,
            exporterAddress,
            templateCache,
            options.MaxDatagramBytes,
            options.MaxRecordsPerPacket);
    }

    public static NetFlowParseResult Parse(
        ReadOnlySpan<byte> datagram,
        IPAddress exporterAddress,
        NetFlowTemplateCache templateCache,
        int maxDatagramBytes = 8192,
        int maxRecordsPerPacket = 512,
        int exporterPort = 0)
    {
        ArgumentNullException.ThrowIfNull(exporterAddress);
        ArgumentNullException.ThrowIfNull(templateCache);

        if (maxDatagramBytes <= 0 || maxRecordsPerPacket <= 0)
        {
            return Failure(0, "NETFLOW_INVALID_BOUNDS", "Parser bounds must be positive.");
        }

        if (datagram.Length > maxDatagramBytes)
        {
            return Failure(0, "NETFLOW_OVERSIZED", $"Datagram length {datagram.Length} exceeds MaxDatagramBytes ({maxDatagramBytes}).");
        }

        if (datagram.Length < 2)
        {
            return Failure(0, "NETFLOW_TRUNCATED", "Datagram is too short to contain a NetFlow/IPFIX version.");
        }

        ushort version = BinaryPrimitives.ReadUInt16BigEndian(datagram[..2]);
        return version switch
        {
            Version5 => ParseV5(datagram, exporterAddress, maxRecordsPerPacket),
            Version9 => ParseTemplateBasedPacket(datagram, exporterAddress, templateCache, maxRecordsPerPacket, exporterPort, isIpfix: false),
            Version10 => ParseTemplateBasedPacket(datagram, exporterAddress, templateCache, maxRecordsPerPacket, exporterPort, isIpfix: true),
            _ => Failure(version, "NETFLOW_UNSUPPORTED_VERSION", $"Unsupported NetFlow/IPFIX version {version}.")
        };
    }

    private static NetFlowParseResult ParseV5(
        ReadOnlySpan<byte> datagram,
        IPAddress exporterAddress,
        int maxRecordsPerPacket)
    {
        if (datagram.Length < V5HeaderBytes)
        {
            return Failure(Version5, "NETFLOW_TRUNCATED", "NetFlow v5 header is truncated.");
        }

        ushort count = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(2, 2));
        if (count == 0)
        {
            return Failure(Version5, "NETFLOW_EMPTY_COUNT", "NetFlow v5 header declares 0 records.");
        }

        if (count > maxRecordsPerPacket)
        {
            return Failure(Version5, "NETFLOW_TOO_MANY_RECORDS", $"NetFlow v5 record count {count} exceeds MaxRecordsPerPacket ({maxRecordsPerPacket}).");
        }

        int expectedLength = V5HeaderBytes + (count * V5RecordBytes);
        if (datagram.Length < expectedLength)
        {
            return Failure(Version5, "NETFLOW_TRUNCATED", $"NetFlow v5 packet truncated: expected at least {expectedLength} bytes, got {datagram.Length}.");
        }

        uint unixSecs = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(8, 4));
        uint unixNsecs = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(12, 4));
        DateTimeOffset packetTimestamp = ResolveUnixTimestamp(unixSecs, unixNsecs);

        var entries = new List<TumLogEntry>(count);
        for (int i = 0; i < count; i++)
        {
            var rec = datagram.Slice(V5HeaderBytes + (i * V5RecordBytes), V5RecordBytes);
            var flow = new FlowRecord
            {
                SourceIp = new IPAddress(rec.Slice(0, 4)).ToString(),
                DestinationIp = new IPAddress(rec.Slice(4, 4)).ToString(),
                Packets = BinaryPrimitives.ReadUInt32BigEndian(rec.Slice(16, 4)),
                Bytes = BinaryPrimitives.ReadUInt32BigEndian(rec.Slice(20, 4)),
                SourcePort = BinaryPrimitives.ReadUInt16BigEndian(rec.Slice(32, 2)),
                DestinationPort = BinaryPrimitives.ReadUInt16BigEndian(rec.Slice(34, 2)),
                TcpFlags = rec[37],
                Protocol = rec[38],
                TimestampUtc = packetTimestamp
            };

            entries.Add(BuildFlowLogEntry(flow, exporterAddress, Version5, packetTimestamp));
        }

        return new NetFlowParseResult(true, Version5, entries);
    }

    private static NetFlowParseResult ParseTemplateBasedPacket(
        ReadOnlySpan<byte> datagram,
        IPAddress exporterAddress,
        NetFlowTemplateCache templateCache,
        int maxRecordsPerPacket,
        int exporterPort,
        bool isIpfix)
    {
        ushort version = isIpfix ? Version10 : Version9;
        int headerBytes = isIpfix ? IpfixHeaderBytes : V9HeaderBytes;

        if (datagram.Length < headerBytes)
        {
            return Failure(version, "NETFLOW_TRUNCATED", $"NetFlow v{version} header is truncated.");
        }

        int messageEnd = datagram.Length;
        if (isIpfix)
        {
            ushort declaredLength = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(2, 2));
            if (declaredLength < IpfixHeaderBytes || declaredLength > datagram.Length)
            {
                return Failure(version, "NETFLOW_MALFORMED_LENGTH", $"IPFIX message length {declaredLength} is invalid for datagram of {datagram.Length} bytes.");
            }

            messageEnd = declaredLength;
        }

        uint exportTimeSecs = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(isIpfix ? 4 : 8, 4));
        uint domainId = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(isIpfix ? 12 : 16, 4));
        DateTimeOffset packetTimestamp = ResolveUnixTimestamp(exportTimeSecs, 0);

        ushort templateSetId = isIpfix ? IpfixTemplateSetId : V9TemplateFlowSetId;
        ushort optionsTemplateSetId = isIpfix ? IpfixOptionsTemplateSetId : V9OptionsTemplateFlowSetId;

        var entries = new List<TumLogEntry>();
        var staged = new Dictionary<ushort, NetFlowTemplate>();
        var updates = new List<NetFlowTemplate>();
        var accessOrder = new List<(bool IsWrite, ushort TemplateId, NetFlowTemplate? Template)>();
        int offset = headerBytes;

        while (offset < messageEnd)
        {
            if (offset + FlowSetHeaderBytes > messageEnd)
            {
                return Failure(version, "NETFLOW_TRUNCATED", $"Truncated FlowSet/Set header at offset {offset}.");
            }

            ushort setId = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(offset, 2));
            ushort setLength = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(offset + 2, 2));
            if (setLength < FlowSetHeaderBytes || offset + setLength > messageEnd)
            {
                return Failure(version, "NETFLOW_MALFORMED_LENGTH", $"FlowSet/Set {setId} at offset {offset} has invalid length {setLength}.");
            }

            var setPayload = datagram.Slice(offset + FlowSetHeaderBytes, setLength - FlowSetHeaderBytes);
            offset += setLength;

            if (setId == templateSetId || setId == optionsTemplateSetId)
            {
                bool isOptions = setId == optionsTemplateSetId;
                int prevUpdates = updates.Count;
                var templateError = ParseTemplateSet(
                    setPayload,
                    version,
                    staged,
                    updates,
                    templateCache.MaxFields,
                    isIpfix,
                    isOptions);
                if (templateError is not null)
                {
                    return templateError;
                }

                for (int u = prevUpdates; u < updates.Count; u++)
                {
                    accessOrder.Add((true, updates[u].TemplateId, updates[u]));
                }
            }
            else if (setId >= MinDataSetId)
            {
                if (!staged.TryGetValue(setId, out var template) &&
                    (!templateCache.TryGet(exporterAddress, version, domainId, setId, out template, exporterPort) || template is null))
                {
                    // Template not yet received or expired: skip this Data Set without failing the whole packet.
                    continue;
                }

                accessOrder.Add((false, setId, null));

                var dataError = ParseDataSet(
                    setPayload,
                    exporterAddress,
                    version,
                    template,
                    packetTimestamp,
                    maxRecordsPerPacket,
                    isIpfix,
                    entries);
                if (dataError is not null)
                {
                    return dataError;
                }
            }
            // Reserved FlowSet/Set IDs (< 256) other than template/options are ignored per RFC 3954 / RFC 7011.
        }

        foreach (var access in accessOrder)
        {
            if (access.IsWrite && access.Template is not null)
            {
                templateCache.Set(exporterAddress, version, domainId, access.Template, exporterPort);
            }
            else
            {
                _ = templateCache.TryGet(exporterAddress, version, domainId, access.TemplateId, out _, exporterPort);
            }
        }

        return new NetFlowParseResult(true, version, entries);
    }

    private static NetFlowParseResult? ParseTemplateSet(
        ReadOnlySpan<byte> payload,
        ushort version,
        Dictionary<ushort, NetFlowTemplate> staged,
        List<NetFlowTemplate> updates,
        int maxFields,
        bool isIpfix,
        bool isOptions)
    {
        int pos = 0;
        int minHeaderBytes = isOptions ? 6 : 4;

        while (pos + (isIpfix ? 4 : minHeaderBytes) <= payload.Length)
        {
            ushort templateId = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
            ushort fieldCount;
            ushort scopeFieldCount = 0;

            if (isIpfix)
            {
                fieldCount = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 2, 2));
                // UDP withdrawals (including four-byte Options withdrawals) are ignored.
                if (fieldCount == 0)
                {
                    pos += 4;
                    continue;
                }

                if (isOptions)
                {
                    if (pos + 6 > payload.Length)
                        return Failure(version, "NETFLOW_TRUNCATED", "Truncated Options Template header.");
                    scopeFieldCount = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 4, 2));
                }

                pos += minHeaderBytes;

                if (isOptions && (scopeFieldCount == 0 || scopeFieldCount > fieldCount))
                {
                    return Failure(version, "NETFLOW_MALFORMED_TEMPLATE", $"IPFIX Options Template {templateId} has invalid scopeFieldCount {scopeFieldCount} for fieldCount {fieldCount}.");
                }
            }
            else if (isOptions)
            {
                ushort scopeBytes = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 2, 2));
                ushort optionBytes = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 4, 2));
                pos += minHeaderBytes;

                if ((scopeBytes % 4) != 0 || (optionBytes % 4) != 0)
                {
                    return Failure(version, "NETFLOW_MALFORMED_TEMPLATE", $"NetFlow v9 Options Template {templateId} has non-4-byte-aligned lengths ({scopeBytes}, {optionBytes}).");
                }

                scopeFieldCount = (ushort)(scopeBytes / 4);
                int total = scopeFieldCount + (optionBytes / 4);
                if (total > ushort.MaxValue)
                {
                    return Failure(version, "NETFLOW_TOO_MANY_FIELDS", "NetFlow v9 Options Template field count overflow.");
                }

                fieldCount = (ushort)total;
            }
            else
            {
                fieldCount = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 2, 2));
                pos += minHeaderBytes;
            }

            if (templateId < MinDataSetId)
            {
                return Failure(version, "NETFLOW_MALFORMED_TEMPLATE", $"Template ID {templateId} is in reserved range (< 256).");
            }

            if (fieldCount == 0 || fieldCount > maxFields)
            {
                return Failure(version, "NETFLOW_TOO_MANY_FIELDS", $"Template {templateId} field count {fieldCount} exceeds bounds (1..{maxFields}).");
            }

            var fields = new NetFlowTemplateField[fieldCount];
            for (int i = 0; i < fieldCount; i++)
            {
                if (pos + 4 > payload.Length)
                {
                    return Failure(version, "NETFLOW_TRUNCATED", $"Template {templateId} field specifier {i} is truncated.");
                }

                ushort rawFieldId = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
                ushort fieldLength = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 2, 2));
                pos += 4;

                bool isEnterprise = isIpfix && (rawFieldId & 0x8000) != 0;
                ushort fieldId = isIpfix ? (ushort)(rawFieldId & 0x7FFF) : rawFieldId;
                uint pen = 0;

                if (isEnterprise)
                {
                    if (pos + 4 > payload.Length)
                    {
                        return Failure(version, "NETFLOW_TRUNCATED", $"IPFIX enterprise PEN for template {templateId} field {i} is truncated.");
                    }

                    pen = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(pos, 4));
                    pos += 4;
                }

                if (!isIpfix && fieldLength == VariableLengthMarker)
                {
                    return Failure(version, "NETFLOW_MALFORMED_TEMPLATE", $"NetFlow v9 template {templateId} cannot use variable-length marker 65535.");
                }

                fields[i] = new NetFlowTemplateField(
                    fieldId,
                    fieldLength,
                    pen,
                    isEnterprise,
                    IsScope: isOptions && i < scopeFieldCount);
            }

            var definition = new NetFlowTemplate(templateId, isOptions, scopeFieldCount, fields);
            staged[templateId] = definition;
            updates.Add(definition);
        }

        if (isIpfix && payload[pos..].ContainsAnyExcept((byte)0))
            return Failure(version, "NETFLOW_MALFORMED_PADDING", "IPFIX set padding must be zero.");

        return null;
    }

    private static NetFlowParseResult? ParseDataSet(
        ReadOnlySpan<byte> payload,
        IPAddress exporterAddress,
        ushort version,
        NetFlowTemplate template,
        DateTimeOffset packetTimestamp,
        int maxRecordsPerPacket,
        bool isIpfix,
        List<TumLogEntry> entries)
    {
        if (template.MinimumRecordLength == 0)
        {
            return Failure(version, "NETFLOW_MALFORMED_TEMPLATE", $"Template {template.TemplateId} has zero record length.");
        }

        int pos = 0;
        while (pos + template.MinimumRecordLength <= payload.Length)
        {
            if (entries.Count >= maxRecordsPerPacket)
            {
                return Failure(version, "NETFLOW_TOO_MANY_RECORDS", $"NetFlow v{version} record count exceeds MaxRecordsPerPacket ({maxRecordsPerPacket}).");
            }

            var flow = new FlowRecord { TimestampUtc = packetTimestamp };
            var fields = template.Fields;

            for (int i = 0; i < fields.Count; i++)
            {
                var field = fields[i];
                int fieldLen;

                if (isIpfix && field.Length == VariableLengthMarker)
                {
                    if (pos >= payload.Length)
                    {
                        return Failure(version, "NETFLOW_TRUNCATED", $"Truncated variable-length prefix in template {template.TemplateId}.");
                    }

                    byte len1 = payload[pos++];
                    if (len1 < 255)
                    {
                        fieldLen = len1;
                    }
                    else
                    {
                        if (pos + 2 > payload.Length)
                        {
                            return Failure(version, "NETFLOW_TRUNCATED", $"Truncated 2-byte variable-length prefix in template {template.TemplateId}.");
                        }

                        fieldLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
                        pos += 2;
                    }

                    if (fieldLen > MaxVariableFieldBytes)
                    {
                        return Failure(version, "NETFLOW_MALFORMED_LENGTH", $"Variable-length field {field.FieldId} length {fieldLen} exceeds {MaxVariableFieldBytes}.");
                    }
                }
                else
                {
                    fieldLen = field.Length;
                }

                if (pos + fieldLen > payload.Length)
                {
                    return Failure(version, "NETFLOW_TRUNCATED", $"Data record truncated in template {template.TemplateId} at field {field.FieldId}.");
                }

                var valueSpan = payload.Slice(pos, fieldLen);
                pos += fieldLen;

                ApplyField(ref flow, field, valueSpan, isIpfix);
            }

            entries.Add(BuildFlowLogEntry(flow, exporterAddress, version, packetTimestamp));
        }

        if (isIpfix && payload[pos..].ContainsAnyExcept((byte)0))
            return Failure(version, "NETFLOW_MALFORMED_PADDING", "IPFIX set padding must be zero.");

        return null;
    }

    private static void ApplyField(ref FlowRecord flow, NetFlowTemplateField field, ReadOnlySpan<byte> value, bool isIpfix)
    {
        if (field.IsScope)
        {
            if (!isIpfix)
            {
                return;
            }

            if (field.IsEnterprise)
            {
                flow.AddExtraAttribute(
                    string.Create(CultureInfo.InvariantCulture, $"pen.{field.EnterpriseNumber}.{field.FieldId}"),
                    FormatEnterpriseValue(value));
                return;
            }

            flow.AddExtraAttribute(
                string.Create(CultureInfo.InvariantCulture, $"ipfix.scope.{field.FieldId}"),
                FormatEnterpriseValue(value));
            return;
        }

        if (field.IsEnterprise)
        {
            flow.AddExtraAttribute(
                string.Create(CultureInfo.InvariantCulture, $"pen.{field.EnterpriseNumber}.{field.FieldId}"),
                FormatEnterpriseValue(value));
            return;
        }

        switch (field.FieldId)
        {
            case IeSourceIpv4Address when value.Length == 4:
                flow.SourceIp = new IPAddress(value).ToString();
                break;
            case IeDestinationIpv4Address when value.Length == 4:
                flow.DestinationIp = new IPAddress(value).ToString();
                break;
            case IeSourceIpv6Address when value.Length == 16:
                flow.SourceIp = new IPAddress(value).ToString();
                break;
            case IeDestinationIpv6Address when value.Length == 16:
                flow.DestinationIp = new IPAddress(value).ToString();
                break;
            case IeSourceTransportPort when value.Length is >= 1 and <= 2:
                flow.SourcePort = (ushort)ReadBigEndianUInt64(value);
                break;
            case IeDestinationTransportPort when value.Length is >= 1 and <= 2:
                flow.DestinationPort = (ushort)ReadBigEndianUInt64(value);
                break;
            case IeProtocolIdentifier when value.Length == 1:
                flow.Protocol = value[0];
                break;
            case IeTcpControlBits when value.Length is >= 1 and <= 2:
                flow.TcpFlags = (ushort)ReadBigEndianUInt64(value);
                break;
            case IeOctetDeltaCount or IeOctetTotalCount when value.Length is >= 1 and <= 8:
                flow.Bytes = ReadBigEndianUInt64(value);
                break;
            case IeInitiatorOctets when value.Length is >= 1 and <= 8:
                flow.InitiatorOctets = ReadBigEndianUInt64(value);
                break;
            case IeResponderOctets when value.Length is >= 1 and <= 8:
                flow.ResponderOctets = ReadBigEndianUInt64(value);
                break;
            case IePacketDeltaCount or IePacketTotalCount when value.Length is >= 1 and <= 8:
                flow.Packets = ReadBigEndianUInt64(value);
                break;
            case IeFlowStartSeconds or IeFlowEndSeconds when value.Length == 4:
                uint secs = BinaryPrimitives.ReadUInt32BigEndian(value);
                if (secs > 0)
                {
                    flow.TimestampUtc = DateTimeOffset.FromUnixTimeSeconds(secs);
                }
                break;
            case IeFlowStartMilliseconds or IeFlowEndMilliseconds when value.Length == 8:
                ulong ms = ReadBigEndianUInt64(value);
                if (ms > 0 && ms <= (ulong)DateTimeOffset.MaxValue.ToUnixTimeMilliseconds())
                {
                    flow.TimestampUtc = DateTimeOffset.FromUnixTimeMilliseconds((long)ms);
                }
                break;
            case IeInterfaceName when value.Length > 0:
                flow.AddExtraAttribute("InterfaceName", DecodeUtf8Trimmed(value));
                break;
            case IeApplicationName when value.Length > 0:
                flow.AddExtraAttribute("ApplicationName", DecodeUtf8Trimmed(value));
                break;
        }
    }

    private static TumLogEntry BuildFlowLogEntry(
        FlowRecord flow,
        IPAddress exporterAddress,
        ushort version,
        DateTimeOffset defaultTimestamp)
    {
        string exporterIp = exporterAddress.IsIPv4MappedToIPv6
            ? exporterAddress.MapToIPv4().ToString()
            : exporterAddress.ToString();

        string srcIp = string.IsNullOrEmpty(flow.SourceIp) ? exporterIp : flow.SourceIp;
        string dstIp = flow.DestinationIp ?? "0.0.0.0";
        string protoName = flow.Protocol.HasValue ? FormatProtocol(flow.Protocol.Value) : "UNKNOWN";
        string tcpFlags = FormatTcpFlags(flow.TcpFlags);
        string versionStr = version.ToString(CultureInfo.InvariantCulture);

        var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["FlowVersion"] = versionStr,
            ["ExporterIp"] = exporterIp,
            ["SourceIp"] = srcIp,
            [TumLogAttributes.DestinationIp] = dstIp,
            [TumLogAttributes.Protocol] = protoName,
            [TumLogAttributes.SourcePort] = flow.SourcePort.ToString(CultureInfo.InvariantCulture),
            [TumLogAttributes.DestinationPort] = flow.DestinationPort.ToString(CultureInfo.InvariantCulture),
            [TumLogAttributes.BytesReceived] = flow.Bytes.ToString(CultureInfo.InvariantCulture),
            ["Packets"] = flow.Packets.ToString(CultureInfo.InvariantCulture),
            ["TcpFlags"] = tcpFlags
        };

        if (flow.InitiatorOctets is { } sent) attributes["InitiatorOctets"] = sent.ToString(CultureInfo.InvariantCulture);
        if (flow.ResponderOctets is { } received) attributes["ResponderOctets"] = received.ToString(CultureInfo.InvariantCulture);

        if (flow.ExtraAttributes is not null)
        {
            foreach (var (key, val) in flow.ExtraAttributes)
            {
                if (attributes.Count >= TumLogAttributes.MaxCount)
                {
                    break;
                }

                if (!string.IsNullOrWhiteSpace(val))
                {
                    attributes.TryAdd(key, val);
                }
            }
        }

        string message = string.Create(
            CultureInfo.InvariantCulture,
            $"NetFlow v{versionStr} {protoName} {srcIp}:{flow.SourcePort} -> {dstIp}:{flow.DestinationPort} bytes={flow.Bytes} packets={flow.Packets} flags={tcpFlags}");

        return new TumLogEntry
        {
            TimestampUtc = flow.TimestampUtc == default ? defaultTimestamp : flow.TimestampUtc,
            EventName = string.Create(CultureInfo.InvariantCulture, $"NETFLOW.V{versionStr}.FLOW"),
            StandardAction = "NETFLOW.FLOW",
            Category = LogCategory.AuditTrail,
            Severity = "Information",
            ApplicationName = "netflow",
            ClientIp = srcIp,
            PayloadSanitized = message,
            Attributes = attributes
        };
    }

    private static DateTimeOffset ResolveUnixTimestamp(uint unixSecs, uint unixNsecs)
    {
        if (unixSecs == 0)
        {
            return DateTimeOffset.UtcNow;
        }

        long ticks = Math.Min(unixNsecs, 999_999_999u) / 100;
        return DateTimeOffset.FromUnixTimeSeconds(unixSecs).AddTicks(ticks);
    }

    private static ulong ReadBigEndianUInt64(ReadOnlySpan<byte> bytes)
    {
        ulong result = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            result = (result << 8) | bytes[i];
        }

        return result;
    }

    private static string FormatProtocol(byte protocol) => protocol switch
    {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        132 => "SCTP",
        _ => protocol.ToString(CultureInfo.InvariantCulture)
    };

    private static string FormatTcpFlags(ushort flags)
        => string.Create(CultureInfo.InvariantCulture, $"0x{flags:X2}");

    private static string DecodeUtf8Trimmed(ReadOnlySpan<byte> bytes)
    {
        int len = bytes.Length;
        while (len > 0 && bytes[len - 1] == 0)
        {
            len--;
        }

        return len == 0 ? string.Empty : Encoding.UTF8.GetString(bytes[..len]);
    }

    private static string FormatEnterpriseValue(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            return string.Empty;
        }

        if (bytes.Length <= 8)
        {
            return ReadBigEndianUInt64(bytes).ToString(CultureInfo.InvariantCulture);
        }

        return Convert.ToHexString(bytes);
    }

    private static NetFlowParseResult Failure(ushort version, string errorCode, string errorMessage)
        => new(false, version, Array.Empty<TumLogEntry>(), errorCode, errorMessage);

    private struct FlowRecord
    {
        public string? SourceIp;
        public string? DestinationIp;
        public ushort SourcePort;
        public ushort DestinationPort;
        public byte? Protocol;
        public ushort TcpFlags;
        public ulong Bytes;
        public ulong? InitiatorOctets;
        public ulong? ResponderOctets;
        public ulong Packets;
        public DateTimeOffset TimestampUtc;
        public List<KeyValuePair<string, string>>? ExtraAttributes;

        public void AddExtraAttribute(string key, string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return;
            }

            ExtraAttributes ??= new List<KeyValuePair<string, string>>();
            if (ExtraAttributes.Count < TumLogAttributes.MaxCount)
            {
                ExtraAttributes.Add(new KeyValuePair<string, string>(key, value));
            }
        }
    }
}

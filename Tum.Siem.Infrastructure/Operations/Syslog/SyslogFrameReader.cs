// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers;
using System.Text;

namespace Tum.Siem.Infrastructure.Operations.Syslog;

public enum SyslogFrameStatus
{
    /// <summary>A frame was consumed from the buffer (its message may be empty for blank lines).</summary>
    Complete,

    /// <summary>More bytes are needed.</summary>
    Incomplete,

    /// <summary>The stream violates framing or the size limit; the connection should be closed.</summary>
    Invalid
}

/// <summary>
/// Splits a syslog-over-TCP byte stream into messages per RFC 6587: octet-counting
/// (<c>"&lt;len&gt; &lt;msg&gt;"</c>) when the frame starts with a non-zero digit followed by a space,
/// otherwise non-transparent framing terminated by LF.
/// </summary>
public static class SyslogFrameReader
{
    private const int MaxLengthDigits = 6;

    public static SyslogFrameStatus TryReadFrame(ref ReadOnlySequence<byte> buffer, int maxMessageBytes, out string? message)
    {
        message = null;
        if (buffer.IsEmpty)
        {
            return SyslogFrameStatus.Incomplete;
        }

        var reader = new SequenceReader<byte>(buffer);
        if (reader.TryPeek(out byte first) && first is >= (byte)'1' and <= (byte)'9')
        {
            var status = TryReadOctetCounted(ref reader, maxMessageBytes, out message, out bool isOctetCounted);
            if (isOctetCounted)
            {
                if (status == SyslogFrameStatus.Complete)
                {
                    buffer = buffer.Slice(reader.Position);
                }

                return status;
            }

            reader = new SequenceReader<byte>(buffer);
        }

        if (!reader.TryReadTo(out ReadOnlySequence<byte> line, (byte)'\n'))
        {
            return buffer.Length > maxMessageBytes ? SyslogFrameStatus.Invalid : SyslogFrameStatus.Incomplete;
        }

        if (line.Length > maxMessageBytes)
        {
            return SyslogFrameStatus.Invalid;
        }

        message = Decode(line);
        buffer = buffer.Slice(reader.Position);
        return SyslogFrameStatus.Complete;
    }

    /// <summary>
    /// True when the buffer begins like an octet-counted frame (1–6 digits, the first non-zero, then a
    /// space or end of data). Used at end of stream to reject truncated octet-counted frames.
    /// </summary>
    public static bool StartsWithOctetCount(ReadOnlySequence<byte> buffer)
    {
        var reader = new SequenceReader<byte>(buffer);
        if (!reader.TryPeek(out byte first) || first is < (byte)'1' or > (byte)'9')
        {
            return false;
        }

        int digits = 0;
        while (reader.TryRead(out byte b))
        {
            if (b is >= (byte)'0' and <= (byte)'9')
            {
                if (++digits > MaxLengthDigits)
                {
                    return false;
                }

                continue;
            }

            return b == (byte)' ';
        }

        return true;
    }

    /// <summary>Normalizes one syslog message: UTF-8, without trailing CR/LF/NUL.</summary>
    public static string Decode(ReadOnlySequence<byte> bytes)
        => bytes.IsSingleSegment ? Decode(bytes.FirstSpan) : Encoding.UTF8.GetString(bytes).TrimEnd('\r', '\n', '\0');

    /// <summary>Normalizes one contiguous syslog payload: trims trailing CR/LF/NUL bytes before UTF-8 decoding.</summary>
    public static string Decode(ReadOnlySpan<byte> bytes)
    {
        int end = bytes.Length;
        while (end > 0 && bytes[end - 1] is (byte)'\r' or (byte)'\n' or 0)
        {
            end--;
        }

        return end == 0 ? string.Empty : Encoding.UTF8.GetString(bytes[..end]);
    }

    private static SyslogFrameStatus TryReadOctetCounted(
        ref SequenceReader<byte> reader,
        int maxMessageBytes,
        out string? message,
        out bool isOctetCounted)
    {
        message = null;
        isOctetCounted = false;
        long length = 0;
        int digits = 0;

        while (reader.TryPeek(out byte b))
        {
            if (b is >= (byte)'0' and <= (byte)'9')
            {
                if (++digits > MaxLengthDigits)
                {
                    return SyslogFrameStatus.Incomplete; // not a length prefix; caller falls back to LF framing
                }

                length = (length * 10) + (b - '0');
                reader.Advance(1);
                continue;
            }

            if (b != (byte)' ')
            {
                return SyslogFrameStatus.Incomplete; // digits not followed by SP: LF framing
            }

            reader.Advance(1);
            isOctetCounted = true;
            if (length > maxMessageBytes)
            {
                return SyslogFrameStatus.Invalid;
            }

            if (reader.Remaining < length)
            {
                return SyslogFrameStatus.Incomplete;
            }

            message = Decode(reader.UnreadSequence.Slice(0, length));
            reader.Advance(length);
            return SyslogFrameStatus.Complete;
        }

        // Only digits so far: could still become a length prefix once more bytes arrive.
        isOctetCounted = true;
        return SyslogFrameStatus.Incomplete;
    }
}

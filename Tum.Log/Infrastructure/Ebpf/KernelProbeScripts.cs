// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using Tum.Log.Core.Models.Ebpf;

namespace Tum.Log.Infrastructure.Ebpf;

/// <summary>
/// The kernel programs and the parsers for their event lines.
/// A rename is two lines (R = old name, N = new name) with the thread id in field 3: both names stay whole str()
/// fields (a fixed-size buf() read can fault on a name at the top of the stack), and both printfs come from one probe
/// run on one CPU, so N always directly follows its R for that thread.
/// Every script starts with BEGIN { printf("ready") }: BEGIN fires once all probes are attached, unlike bpftrace's
/// "attached_probes" message, which can precede the last attach.
/// Line safety: fields are tab-separated. Strings an attacker controls either go through bpftrace's %r (which escapes
/// tabs and other control bytes as \xHH) or are the last field (taken whole), so a crafted process or file name
/// cannot shift fields. $1 is the host's own pid: the probes never report the SIEM's own file activity (pids are
/// compared in the kernel's namespace, so in a container run it with the host pid namespace: --pid=host).
/// </summary>
public static class KernelProbeScripts
{
    private const int OTrunc = 0x200;

    /// <summary>
    /// str() limit passed as BPFTRACE_MAX_STRLEN / BPFTRACE_STRLEN (default 64). 200 is bpftrace's ceiling
    /// (strings live on the 512-byte BPF stack), so paths keep 199 bytes; a path that reaches it is flagged PathTruncated.
    /// </summary>
    public const int MaxStrLen = 200;

    /// <summary>
    /// File syscalls (openat only with O_WRONLY | O_RDWR | O_CREAT | O_TRUNC = 0x243, i.e. opens that can change a file). Paths are the syscall arguments as given (relative paths stay relative).
    /// Uses arrow syntax (<c>args-&gt;field</c>) so probes compile on both bpftrace 0.17 (Debian 12) and bpftrace &gt;= 0.20.
    /// ponytail: argument paths, not resolved ones; kfunc:security_file_open + path() resolves symlinks/dirfds if needed.
    /// </summary>
    public const string FileScript = """
        BEGIN { printf("ready\n"); }
        tracepoint:syscalls:sys_enter_openat /pid != $1 && (args->flags & 0x243)/ { printf("O\t%d\t%d\t%d\t%r\t%s\n", pid, uid, args->flags, buf(comm, 16), str(args->filename)); }
        tracepoint:syscalls:sys_enter_truncate /pid != $1/ { printf("T\t%d\t%d\t0\t%r\t%s\n", pid, uid, buf(comm, 16), str(args->path)); }
        tracepoint:syscalls:sys_enter_unlinkat /pid != $1/ { printf("U\t%d\t%d\t0\t%r\t%s\n", pid, uid, buf(comm, 16), str(args->pathname)); }
        tracepoint:syscalls:sys_enter_renameat2 /pid != $1/ { printf("R\t%d\t%d\t%d\t%r\t%s\n", pid, uid, tid, buf(comm, 16), str(args->oldname)); printf("N\t%d\t%d\t%d\t%r\t%s\n", pid, uid, tid, buf(comm, 16), str(args->newname)); }
        tracepoint:syscalls:sys_enter_fchmodat /pid != $1/ { printf("C\t%d\t%d\t%o\t%r\t%s\n", pid, uid, args->mode, buf(comm, 16), str(args->filename)); }
        tracepoint:syscalls:sys_enter_fchownat /pid != $1/ { printf("W\t%d\t%d\t%d\t%r\t%s\n", pid, uid, args->user, buf(comm, 16), str(args->filename)); }
        """;

    /// <summary>
    /// Every received IPv4 packet (ETH_P_IP, as stored in skb->protocol on little-endian): interface, length and the
    /// first 64 bytes from the IP header (bpftrace's buf() limit; enough for IP + TCP/UDP + a DNS question start).
    /// </summary>
    public const string PacketScript = """
        BEGIN { printf("ready\n"); }
        tracepoint:net:netif_receive_skb { $skb = (struct sk_buff *)args->skbaddr; if ($skb->protocol == 0x0008) { printf("P\t%s\t%d\t%r\n", str(args->name), $skb->len, buf($skb->head + $skb->network_header, 64)); } }
        """;

    /// <summary>Joins rename halves; one per probe stream (lines arrive on a single reader thread).</summary>
    public sealed class FileLineParser
    {
        private readonly Dictionary<int, string> _renameFrom = new();

        /// <summary>A file event, or null for a non-event line or the first half of a rename.</summary>
        public EbpfFileTraceRaw? Parse(string line)
        {
            if (line.StartsWith("R\t", StringComparison.Ordinal))
            {
                string[] r = line.Split('\t', 6);
                if (r.Length == 6 && int.TryParse(r[3], NumberStyles.None, CultureInfo.InvariantCulture, out int tid))
                {
                    if (_renameFrom.Count > 4096)
                    {
                        _renameFrom.Clear();   // halves whose N the kernel dropped
                    }

                    _renameFrom[tid] = r[5];
                }

                return null;
            }

            var raw = ParseFileLine(line);
            if (raw?.Syscall == EbpfFileSyscall.RenameAt)
            {
                string[] n = line.Split('\t', 5);
                if (!int.TryParse(n[3], NumberStyles.None, CultureInfo.InvariantCulture, out int tid) || !_renameFrom.Remove(tid, out string? from))
                {
                    return null;
                }

                raw.NewFilePath = raw.FilePath;
                raw.FilePath = from;
                raw.PathTruncated |= IsTruncated(from);
            }

            return raw;
        }
    }

    private static bool IsTruncated(string path) => System.Text.Encoding.UTF8.GetByteCount(path) >= MaxStrLen - 1;

    /// <summary>A single-line file event (for a rename: the N half, new name in FilePath), or null.</summary>
    public static EbpfFileTraceRaw? ParseFileLine(string line)
    {
        string[] f = line.Split('\t', 6);
        if (f.Length < 6 || f[0].Length != 1
            || !int.TryParse(f[1], NumberStyles.None, CultureInfo.InvariantCulture, out int pid)
            || !int.TryParse(f[2], NumberStyles.None, CultureInfo.InvariantCulture, out int uid))
        {
            return null;
        }

        var raw = new EbpfFileTraceRaw
        {
            Pid = pid,
            Uid = uid,
            ProcessName = CString(Unescape(f[4])),
            FilePath = f[5],
            PathTruncated = IsTruncated(f[5]),
            Timestamp = DateTime.UtcNow
        };

        switch (f[0][0])
        {
            case 'O' when int.TryParse(f[3], NumberStyles.None, CultureInfo.InvariantCulture, out int flags):
                raw.Syscall = (flags & OTrunc) != 0 ? EbpfFileSyscall.Truncate : EbpfFileSyscall.Write;
                break;
            case 'T':
                raw.Syscall = EbpfFileSyscall.Truncate;
                break;
            case 'U':
                raw.Syscall = EbpfFileSyscall.UnlinkAt;
                break;
            case 'N':
                raw.Syscall = EbpfFileSyscall.RenameAt;
                break;
            case 'C':
                raw.Syscall = EbpfFileSyscall.Chmod;
                raw.ModeOrPermissions = f[3];
                break;
            case 'W':
                raw.Syscall = EbpfFileSyscall.Chown;
                raw.ModeOrPermissions = "owner:" + f[3];
                break;
            default:
                return null;
        }

        return string.IsNullOrEmpty(raw.FilePath) ? null : raw;
    }

    /// <summary>
    /// A packet line as (interface, Ethernet frame) for <see cref="EbpfPacketSniffer.IngestPacket(byte[], DateTime)"/>: the IP bytes behind
    /// a synthetic Ethernet header (zero MACs, EtherType IPv4), cut to the packet's real length.
    /// </summary>
    public static (string Interface, byte[] Frame)? ParsePacketLine(string line)
    {
        string[] f = line.Split('\t', 4);
        if (f.Length != 4 || f[0] != "P" || !int.TryParse(f[2], NumberStyles.None, CultureInfo.InvariantCulture, out int length))
        {
            return null;
        }

        byte[] ip = Unescape(f[3]);
        int keep = Math.Min(ip.Length, length);
        if (keep < 20)
        {
            return null;
        }

        var frame = new byte[14 + keep];
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), 0x0800);
        ip.AsSpan(0, keep).CopyTo(frame.AsSpan(14));
        return (f[1], frame);
    }

    /// <summary>
    /// Decodes bpftrace %r output: \xHH is a byte, anything else is itself.
    /// ponytail: a literal "\x41" inside a name decodes to "A" (bpftrace does not escape '\'); affects display only.
    /// </summary>
    public static byte[] Unescape(string s)
    {
        var bytes = new List<byte>(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '\\' && i + 3 < s.Length && s[i + 1] == 'x'
                && byte.TryParse(s.AsSpan(i + 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte b))
            {
                bytes.Add(b);
                i += 3;
            }
            else
            {
                bytes.AddRange(System.Text.Encoding.UTF8.GetBytes(s[i].ToString()));
            }
        }

        return bytes.ToArray();
    }

    private static string CString(byte[] bytes)
    {
        int end = Array.IndexOf(bytes, (byte)0);
        return System.Text.Encoding.UTF8.GetString(bytes, 0, end < 0 ? bytes.Length : end);
    }
}

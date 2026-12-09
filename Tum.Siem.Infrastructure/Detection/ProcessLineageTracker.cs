// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Process-tree lineage per endpoint and Living-off-the-Land intent chains. Process, file and network events are linked
/// through <c>pid</c>/<c>ppid</c> (key=value tokens in the payload; see docs/features/DETECTION_ENGINE.md), and a chain
/// is reported once per service-process instance and episode when, inside one service's process subtree:
/// <list type="number">
/// <item>a network-facing service or AI agent process is the root,</item>
/// <item>a shell, interpreter or LotL tool started below it within <see cref="Window"/> before the connection,</item>
/// <item>a credential or secret was read (read-capable access) within <see cref="Window"/> before the connection,</item>
/// <item>a successful outbound connection reached a public IP address.</item>
/// </list>
/// Steps are classified by binary name and path category, never by command-line flags, so polymorphic variants of the
/// same intent land in the same chain. Endpoints are keyed by the agent id (falling back to the application name), and
/// a process record is replaced on each confirmed start, so evidence never survives PID reuse.
/// ponytail: in-memory per instance (capped per endpoint and in endpoints); ClickHouse lineage queries are the upgrade
/// path for multi-replica or multi-day chains.
/// </summary>
public sealed class ProcessLineageTracker
{
    public const string Kind = BehavioralFindingKinds.LotlIntentChain;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(30);
    public const int MaxProcessesPerHost = 20_000;
    public const int MaxHosts = 5_000;
    private const int MaxDepth = 12;

    private static readonly Regex Token = new(@"(?<k>[A-Za-z_]+)=(?<v>""[^""]*""|[^\s|]+)", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));

    private static readonly HashSet<string> ServiceBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "nginx", "httpd", "apache2", "lighttpd", "caddy", "php-fpm", "php-cgi", "w3wp", "iisexpress", "tomcat", "java",
        "node", "deno", "bun", "gunicorn", "uvicorn", "uwsgi", "dotnet", "langflow", "flowise", "jupyter", "ollama", "ray"
    };

    private static readonly HashSet<string> LotlBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh", "bash", "dash", "zsh", "ash", "ksh", "busybox", "cmd", "powershell", "pwsh", "python", "python3", "perl",
        "ruby", "php", "lua", "curl", "wget", "nc", "ncat", "socat", "openssl", "base64", "xxd", "cat", "head", "tail",
        "less", "more", "strings", "dd", "tar", "zip", "scp", "sftp", "rsync", "kubectl", "aws", "az", "gcloud", "gsutil",
        "certutil", "bitsadmin", "mshta", "rundll32", "regsvr32", "wmic", "env", "printenv"
    };

    /// <summary>Credential locations; a leading '/' also matches at the start of a relative path (".env").</summary>
    private static readonly string[] CredentialPaths =
    [
        "/etc/shadow", "/etc/gshadow", "/.aws/credentials", "/.aws/config", "/.kube/config", "/.ssh/id_", "/.docker/config.json",
        "/.git-credentials", "/.netrc", "/.config/gcloud/", "/.azure/", "/environ", "/.env", "/var/run/secrets/kubernetes.io/",
        "/windows/system32/config/sam", "/windows/system32/config/security", "/ntds.dit", "/id_rsa", "/id_ed25519", "/.pgpass", "/credentials.json"
    ];

    private static readonly string[] FailureWords = ["FAIL", "DENIED", "BLOCK", "REJECT", "REFUSED", "TIMEOUT", "ERROR", "DROP"];

    private sealed class Proc
    {
        public int Pid;
        public int Ppid;
        public string Exe = string.Empty;
        public DateTimeOffset StartedAt;   // when this instance (and so its parent link) was observed starting
        public DateTimeOffset? ParentStartedAt;   // the parent instance this process was started under (PID-reuse proof)
        public DateTimeOffset? CredentialReadAt;
        public string? CredentialPath;
    }

    private sealed class Host
    {
        public readonly Dictionary<int, Proc> Procs = new();
        public readonly Dictionary<(int Pid, DateTimeOffset Started), DateTimeOffset> Reported = new();   // service instance -> episode end
        public DateTimeOffset LastSeen;
    }

    private readonly Dictionary<string, Host> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    private readonly TimeProvider _time;

    public ProcessLineageTracker(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    /// <summary>Records the event in its endpoint's process tree; returns the finding when it completes an intent chain.</summary>
    public BehavioralFinding? Observe(TumLogEntry entry)
    {
        string name = entry.EventName ?? string.Empty;
        bool isProcess = name.StartsWith("PROCESS.", StringComparison.OrdinalIgnoreCase);
        bool isFile = name.StartsWith("FILE.", StringComparison.OrdinalIgnoreCase);
        bool isNet = name.StartsWith("NET.", StringComparison.OrdinalIgnoreCase) || name.StartsWith("NETWORK.", StringComparison.OrdinalIgnoreCase);
        if (!isProcess && !isFile && !isNet)
        {
            return null;
        }

        var kv = Parse(entry.PayloadSanitized);
        if (!TryInt(kv, out int pid, "pid", "process_id"))
        {
            return null;
        }

        // The agent id is unique per endpoint (hostnames are not); the ingest controller appends it last.
        string host = Get(kv, "agentId", "agent_id") ?? (string.IsNullOrWhiteSpace(entry.ApplicationName) ? entry.ClientIp : entry.ApplicationName);
        DateTimeOffset now = _time.GetUtcNow();
        DateTimeOffset at = entry.TimestampUtc == default || entry.TimestampUtc > now + TimeSpan.FromMinutes(5) ? now : entry.TimestampUtc;

        lock (_lock)
        {
            var h = HostFor(host, now);
            bool isStart = isProcess && (name.Contains("START", StringComparison.OrdinalIgnoreCase) || name.Contains("CREATE", StringComparison.OrdinalIgnoreCase) ||
                                         name.Contains("EXEC", StringComparison.OrdinalIgnoreCase) || name.Contains("SPAWN", StringComparison.OrdinalIgnoreCase));
            if (!h.Procs.TryGetValue(pid, out var proc) || isStart)
            {
                if (proc == null && h.Procs.Count >= MaxProcessesPerHost)
                {
                    foreach (int old in h.Procs.Values.OrderBy(p => p.StartedAt).Take(MaxProcessesPerHost / 10).Select(p => p.Pid).ToList())
                    {
                        h.Procs.Remove(old);
                    }
                }

                proc = new Proc { Pid = pid, StartedAt = at };   // a confirmed start is a new instance: no evidence carries over
                h.Procs[pid] = proc;
            }

            if (isProcess)
            {
                if (TryInt(kv, out int ppid, "ppid", "parent_pid", "parent_process_id"))
                {
                    if (isStart)
                    {
                        // Bound to the parent instance that exists when the child starts (and started no later than it).
                        proc.Ppid = ppid;
                        proc.ParentStartedAt = h.Procs.TryGetValue(ppid, out var parent) && parent != proc && parent.StartedAt <= at ? parent.StartedAt : null;
                    }
                    else if (proc.Ppid == 0)
                    {
                        proc.Ppid = ppid;   // a later event may name the parent; the instance stays unbound (start-time order decides)
                    }
                }

                if (Get(kv, "exe", "image", "process", "comm") is { } exe)
                {
                    proc.Exe = BaseName(exe);
                }

                // A process may name its own credential target on the command line (cat ~/.aws/credentials).
                if (Get(kv, "cmd", "cmdline", "command_line") is { } cmd && CredentialPathIn(cmd) is { } fromCmd)
                {
                    proc.CredentialReadAt = at;
                    proc.CredentialPath = fromCmd;
                }

                return null;
            }

            if (isFile)
            {
                if (IsReadAccess(name, kv) && Get(kv, "path", "file", "target") is { } path && CredentialPathIn(path) is { } cred)
                {
                    proc.CredentialReadAt = at;
                    proc.CredentialPath = cred;
                }

                return null;
            }

            if (!IsSuccessfulOutbound(name, kv) || PublicPeer(kv) is not { } peer)
            {
                return null;
            }

            return Chain(h, proc, peer, at, host);
        }
    }

    private static BehavioralFinding? Chain(Host h, Proc connector, string peer, DateTimeOffset at, string host)
    {
        bool InEpisode(DateTimeOffset t) => t <= at && at - t <= Window;

        // Walk up from the connector to the service root. Every link below the root must have started in the episode.
        var lineage = new List<Proc>();
        var seen = new HashSet<int>();
        Proc? root = null;
        for (Proc? p = connector; p != null && lineage.Count < MaxDepth && seen.Add(p.Pid); p = ParentOf(h, p))
        {
            lineage.Add(p);
            if (ServiceBinaries.Contains(p.Exe) && p != connector)
            {
                root = p;
                break;
            }

            if (!InEpisode(p.StartedAt))
            {
                return null;   // a stale link: not one episode
            }
        }

        if (root == null)
        {
            return null;
        }

        foreach (var expired in h.Reported.Where(r => at - r.Value > Window).Select(r => r.Key).ToList())
        {
            h.Reported.Remove(expired);
        }

        if (h.Reported.TryGetValue((root.Pid, root.StartedAt), out _))
        {
            return null;   // this service instance already reported this episode
        }

        // The LotL step and the credential read may come from any process in the service's subtree started in the episode.
        var subtree = Descendants(h, root).Where(p => InEpisode(p.StartedAt)).ToList();
        // The chain's order: a LotL step started at or before the credential read. Lineage candidates are preferred.
        // Linear: the earliest LotL start bounds which reads can pair at all; then the first such read, then its LotL.
        var candidates = lineage.Where(p => p != root).Concat(subtree).Distinct().ToList();
        DateTimeOffset? earliestLotl = candidates.Where(p => LotlBinaries.Contains(p.Exe)).Select(p => (DateTimeOffset?)p.StartedAt).Min();
        var credential = earliestLotl is { } first
            ? candidates.FirstOrDefault(c => c.CredentialReadAt is { } t && InEpisode(t) && t >= first)
            : null;
        var lotl = credential == null ? null : candidates.FirstOrDefault(l => LotlBinaries.Contains(l.Exe) && l.StartedAt <= credential.CredentialReadAt);
        if (lotl == null || credential == null)
        {
            return null;
        }

        h.Reported[(root.Pid, root.StartedAt)] = at;
        string chain = string.Join(" -> ", Enumerable.Reverse(lineage).Select(p => $"{(p.Exe.Length > 0 ? p.Exe : "?")}({p.Pid})"));
        return new BehavioralFinding
        {
            Kind = Kind,
            Source = host,
            Score = 90,
            Summary = $"{root.Exe} subtree: {lotl.Exe}({lotl.Pid}) ran, {credential.Exe}({credential.Pid}) read {credential.CredentialPath}, then {connector.Exe}({connector.Pid}) connected to {peer}: {chain}",
            Features = new Dictionary<string, string>
            {
                ["host"] = host,
                ["service"] = root.Exe,
                ["lotlBinary"] = $"{lotl.Exe}({lotl.Pid})",
                ["credentialPath"] = credential.CredentialPath!,
                ["credentialReader"] = $"{credential.Exe}({credential.Pid})",
                ["destination"] = peer,
                ["lineage"] = chain,
                ["depth"] = lineage.Count.ToString(CultureInfo.InvariantCulture)
            }
        };
    }

    /// <summary>A child belongs to the parent instance it started under, not to a later process reusing that PID.</summary>
    private static bool IsChildOf(Proc child, Proc parent)
        => child.Ppid == parent.Pid && (child.ParentStartedAt is { } ps ? ps == parent.StartedAt : parent.StartedAt <= child.StartedAt);

    private static Proc? ParentOf(Host h, Proc p)
        => h.Procs.TryGetValue(p.Ppid, out var parent) && IsChildOf(p, parent) ? parent : null;

    private static IEnumerable<Proc> Descendants(Host h, Proc root)
    {
        var children = h.Procs.Values.ToLookup(p => p.Ppid);
        var stack = new Stack<Proc>([root]);
        var seen = new HashSet<int> { root.Pid };
        while (stack.Count > 0)
        {
            var parent = stack.Pop();
            foreach (var child in children[parent.Pid].Where(c => IsChildOf(c, parent)))
            {
                if (seen.Add(child.Pid))
                {
                    yield return child;
                    stack.Push(child);
                }
            }
        }
    }

    /// <summary>FILE.READ / FILE.OPEN / FILE.ACCESS, or any FILE.* event whose access/op/mode says read.</summary>
    private static bool IsReadAccess(string name, Dictionary<string, string> kv)
    {
        if (Get(kv, "access", "op", "operation", "mode") is { } access)
        {
            return access.Contains("read", StringComparison.OrdinalIgnoreCase) || access is "r" or "rw" or "r+";
        }

        return name.EndsWith(".READ", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".OPEN", StringComparison.OrdinalIgnoreCase) ||
               name.EndsWith(".ACCESS", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>An outbound connection that succeeded: no failure word in the event or its result, not inbound.</summary>
    private static bool IsSuccessfulOutbound(string name, Dictionary<string, string> kv)
    {
        if (FailureWords.Any(w => name.Contains(w, StringComparison.OrdinalIgnoreCase)) ||
            name.Contains("ACCEPT", StringComparison.OrdinalIgnoreCase) || name.Contains("LISTEN", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (Get(kv, "result", "status", "outcome") is { } result &&
            (FailureWords.Any(w => result.Contains(w, StringComparison.OrdinalIgnoreCase)) || result is "0" or "false"))
        {
            return false;
        }

        return Get(kv, "direction", "dir") is not { } dir || dir.StartsWith("out", StringComparison.OrdinalIgnoreCase) ||
               dir.Equals("egress", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The connection's peer when it is a public IP. A name without an IP is unknown scope, never assumed public.</summary>
    private static string? PublicPeer(Dictionary<string, string> kv)
    {
        foreach (string? candidate in new[] { Get(kv, "dst_ip", "dest_ip", "remote_ip", "daddr"), Get(kv, "dst", "dest", "remote") })
        {
            if (candidate != null && ParseIp(candidate) is { } ip)
            {
                return IsPublic(ip) ? (Get(kv, "dst", "dest", "remote") is { } named && named != candidate ? $"{named} ({ip})" : ip.ToString()) : null;
            }
        }

        return null;
    }

    private static IPAddress? ParseIp(string endpoint)
    {
        string s = endpoint.Trim();
        if (s.StartsWith('['))
        {
            int close = s.IndexOf(']');
            if (close < 0)
            {
                return null;
            }

            string port = s[(close + 1)..];
            if (port.Length > 0 && !(port[0] == ':' && int.TryParse(port.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out _)))
            {
                return null;
            }

            s = s[1..close];
        }
        else if (s.Count(c => c == ':') == 1)
        {
            s = s[..s.IndexOf(':')];   // IPv4 (or name) with port; more colons = bare IPv6
        }

        return IPAddress.TryParse(s, out var ip) ? ip : null;
    }

    private static bool IsPublic(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        byte[] b = ip.GetAddressBytes();
        if (b.Length == 4)
        {
            return !(b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) ||
                     (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || b[0] == 0 || b[0] >= 224);
        }

        return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal || ip.IsIPv6Multicast);
    }

    private Host HostFor(string host, DateTimeOffset now)
    {
        if (!_hosts.TryGetValue(host, out var h))
        {
            if (_hosts.Count >= MaxHosts)
            {
                foreach (var key in _hosts.OrderBy(kv => kv.Value.LastSeen).Take(MaxHosts / 10).Select(kv => kv.Key).ToList())
                {
                    _hosts.Remove(key);
                }
            }

            h = new Host();
            _hosts[host] = h;
        }

        h.LastSeen = now;
        return h;
    }

    /// <summary>key=value tokens; the last occurrence wins (metadata the server appends overrides the client's text).</summary>
    private static Dictionary<string, string> Parse(string? payload)
    {
        var kv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(payload))
        {
            return kv;
        }

        try
        {
            foreach (Match m in Token.Matches(payload))
            {
                kv[m.Groups["k"].Value] = m.Groups["v"].Value.Trim('"');
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return kv;
    }

    private static string? Get(Dictionary<string, string> kv, params string[] keys)
        => keys.Select(k => kv.GetValueOrDefault(k)).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

    private static bool TryInt(Dictionary<string, string> kv, out int value, params string[] keys)
    {
        value = 0;
        return Get(kv, keys) is { } s && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out value) && value > 0;
    }

    private static string BaseName(string exe)
    {
        string name = exe.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
    }

    private static string? CredentialPathIn(string text)
    {
        foreach (string token in text.Replace('\\', '/').Split(new[] { ' ', '\t', '"', '\'' }, StringSplitOptions.RemoveEmptyEntries))
        {
            foreach (string p in CredentialPaths)
            {
                if (token.Contains(p, StringComparison.OrdinalIgnoreCase) ||
                    (p[1] == '.' && token.StartsWith(p[1..], StringComparison.OrdinalIgnoreCase)))   // relative dotfile: ".env", ".aws/credentials"
                {
                    return token;
                }
            }
        }

        return null;
    }
}

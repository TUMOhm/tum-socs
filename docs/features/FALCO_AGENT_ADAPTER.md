# Falco Alert Adapter on the Agent (`IMPLEMENTED`: agent-side ingestion)

- **Code References:** `Tum.Siem.Agent/Services/FalcoAlertReader.cs`, `Tum.Siem.Agent/Configuration/AgentOptions.cs` (`falco*` options), `Tum.Siem.Agent/Program.cs`
- **Tests:** `tests/Tum.Log.Tests/FalcoAlertReaderTests.cs`

The agent contains no eBPF code. [Falco](https://falco.org) (with the `modern_ebpf` driver) does the kernel tracing and writes one JSON alert per line to a file; the agent tails that file with the same rotation-safe tailer it uses for log files and sends each alert to the server as a `FALCO.ALERT` event (category `SecurityThreat`). It is stored and searchable like any other agent event and reaches Sigma rules.

## 1. Configure Falco

In `/etc/falco/falco.yaml`:

```yaml
engine:
  kind: modern_ebpf          # no kernel module; needs a kernel with BTF (5.8+ typical)
json_output: true            # one JSON object per alert
json_include_output_property: true
json_include_tags_property: true
file_output:
  enabled: true
  keep_alive: false
  filename: /var/log/falco/events.json
```

Falco runs as root and writes the file; the agent only needs read access. Create the directory so the agent's user can read it (for example group `falco` with mode `0750` on `/var/log/falco` and `0640` on the file, and add the agent user to that group). Rotate with `logrotate` (`copytruncate` or rename-and-recreate: both are handled).

## 2. Enable it on the agent

Off by default, Linux only (ignored elsewhere). In the agent `appsettings.json`:

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `falcoEnabled` | `false` | Turn the adapter on. |
| `falcoAlertFilePath` | none | The `file_output` path above. Required when enabled. |
| `falcoMinimumPriority` | `Notice` | Drop alerts less severe than this Falco priority. |
| `falcoMaxLineBytes` | `16384` | Skip longer lines, whole and counted once (clamped to 1 KiB to 64 KiB). |
| `falcoMaxEventsPerSecond` | `100` | Drop alerts beyond this many per second (clamped to 1 to 10000). |

The agent starts at the end of the file, so alerts written before it started are not replayed.

## 3. What is sent

- **Severity**: Emergency, Alert, Critical to `Critical`; Error to `Error`; Warning to `Warning`; Notice, Informational to `Information`; Debug to `Debug`.
- **Message**: `[falco] <rule> (<priority>): <output>`, then ` | key=value` for `proc.name`, `proc.cmdline`, `user.name`, `container.id`, `container.image.repository`, `fd.name`, `k8s.ns.name`, `k8s.pod.name` (when present), then `tags=` (MITRE tags such as `T1059` and `mitre_execution` pass through unchanged), `source=` and `hostname=`. At most 4096 characters.
- **Timestamp**: Falco's `time` (to 100 ns); the receive time if it is missing or unparsable.

## 4. Guardrails and limits

Oversized lines, lines that are not a Falco JSON alert (bad JSON, no `rule`, unknown `priority`), and alerts over the rate limit are skipped; the agent logs how many of each it dropped since the last report. Alerts below `falcoMinimumPriority` are dropped without a report. The rate limit is a per-second window evaluated when the agent polls (every flush interval), so a burst larger than the limit within one poll is cut to the limit. As with other tailed files, an alert read but not delivered because the server was unreachable is not re-read. `--once` mode does not read Falco. Only the alert file is read: the agent does not start, configure or check Falco, and the repository has not been proven against a live Falco run.

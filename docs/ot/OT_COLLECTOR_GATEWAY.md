# OT Passive Collector Gateway (Purdue L3.5) and the OT Actuation Lock

How OT telemetry reaches TUM-OpenSIEM without the SIEM ever being able to act on the plant.

## Zones and flows

```text
L0-L2  PLCs / RTUs / BACnet controllers / MQTT broker
          |  SPAN or TAP (receive-only)        |  MQTT SUBSCRIBE (TLS 1.3, read-only ACL)
          v                                    v
L3.5   OT collector gateway: dissector + local disk spool
          |  one way: syslog over TLS with client certificates (RFC 5425, 6514) or batched HTTPS
          v
L4     TUM-OpenSIEM (decodes OT records, stores samples, alerts)
```

- **Receive-only capture.** The collector's capture interface sits on a SPAN port or a hardware TAP, has no IP address, and does not transmit. Modbus/TCP (502) and BACnet/IP (47808) are read off the wire, and nothing is polled.
- **MQTT is subscribe-only.** The broker ACL lets the collector's account read topics and never publish (see below). Use TLS 1.3 with a client certificate.
- **Spool, then forward one way.** Records are written to a local disk spool first. They are forwarded north only, as syslog over TLS with client certificates (RFC 5425, port 6514) or as batched HTTPS to the SIEM. Nothing flows south.
- **Record format.** One JSON object per line, as `OtProtocolLogDecoder` reads it (`ot_protocol`, `device_id`, `function_code`, `register_or_topic`, `metric_name`, `metric_value`, ...).

## What this repository enforces

| Control | Where |
| :--- | :--- |
| The SIEM pods get no egress to OT networks on any port. Set `ot.protectedCidrs` with `networkPolicy.enabled=true` to render a NetworkPolicy that allows egress everywhere except those CIDRs. It needs a CNI that enforces NetworkPolicy (Calico, Cilium, ...). NetworkPolicies are additive, so no other policy selecting the SIEM pods may allow those networks. | `deploy/helm/tum-opensiem/templates/siem-ot-egress-networkpolicy.yaml` |
| Automated containment never targets an OT asset. A proposal whose target falls in `Siem:Ot:ProtectedCidrs`, matches `Siem:Ot:ProtectedHosts`, or is a device seen in recent `OT.*` telemetry is `ot-safety-locked`: alert only, with a hand-off to the OT engineer. No approval unlocks it, and approval re-checks the lock, so it fails closed. | `Tum.Siem.Infrastructure/Detection/OtActuationLock.cs`, `ContainmentApprovalService.cs`; `tests/Tum.Log.Tests/OtActuationLockTests.cs` |

The source of an OT event (for example, an unauthorized host writing to a PLC) is not locked: blocking it is IT containment, not actuation on the plant.

## Broker ACL example (Mosquitto)

```text
# The collector's account may read plant topics and may never publish.
user tum-ot-collector
topic read plant/#
```

## Forwarder example (rsyslog, RFC 5425 with client certificates)

```text
global(workDirectory="/var/spool/rsyslog"   # persistent and writable: without it, disk queues fall back to memory
       DefaultNetstreamDriverCAFile="/etc/tum/ca.crt"
       DefaultNetstreamDriverCertFile="/etc/tum/collector.crt"
       DefaultNetstreamDriverKeyFile="/etc/tum/collector.key")
# The main queue is in memory by default: make it durable too, or a crash between acceptance and the action
# queue loses records that never reached the disk queue below.
main_queue(queue.type="Disk" queue.filename="ot_main" queue.syncQueueFiles="on" queue.checkpointInterval="1"
           queue.size="50000000" queue.maxDiskSpace="10g")
action(type="omfwd" target="siem.example.internal" port="6514" protocol="tcp"
       StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"
       StreamDriverPermittedPeers="siem.example.internal"
       TCP_Framing="octet-counted"
       action.resumeRetryCount="-1"
       queue.type="Disk" queue.filename="ot_spool" queue.syncQueueFiles="on"
       queue.checkpointInterval="1" queue.size="50000000" queue.maxDiskSpace="10g")
```

RFC 5425 uses octet-counted framing, so multi-line records stay whole. With `action.resumeRetryCount="-1"` the action retries indefinitely while the SIEM is unreachable.

The pure disk queue with synced files and a checkpoint per record survives a crash or power loss, provided `workDirectory` points at a persistent, writable directory. Without one, rsyslog silently runs these queues in memory. It costs throughput, so measure it at your record rate. A queue is full at whichever limit comes first: `queue.size` (a record count; rsyslog's default can be as low as 1,000 for action queues) or `queue.maxDiskSpace`. Records arriving after that are discarded once the enqueue timeout passes. Set both for the longest outage you plan for. At about 200 bytes a record, 10 GB is about 50 million records, which is why `queue.size` is 50,000,000 here. The main queue and the action queue each have that limit and both spool to `workDirectory`, so that filesystem needs at least 20 GB free for them, plus room for anything else on it. Otherwise it fills before either queue reaches its own limit. To keep them apart, give a queue its own `queue.spoolDirectory` on another filesystem.

A faster `queue.type="LinkedList"` (disk-assisted) queue keeps records in memory until it spills. `queue.saveOnShutdown` saves them only on an orderly shutdown, so a crash loses what was in memory. Use it only where that loss is acceptable, and say so in the deployment record.

Delivery is at least once. After a crash, rsyslog can replay disk-queue records that it handed to the next stage but had not yet checkpointed, so the SIEM can receive the same record more than once. Consumers and detections must tolerate duplicates.

The TCP/TLS action (`omfwd`) gets no application-level acknowledgement from the SIEM: a record already handed to the connection can be lost if the connection fails before the SIEM receives it, even when no queue is full. Where that loss is not acceptable, use RELP (`omrelp` on the collector, `imrelp` in front of the SIEM).

## Not built yet

The collector's own receive-only dissector, and replaying PCAPs through it with drop and lag counters, are not in this repository yet. This document and the controls above define the boundary that collector must respect.

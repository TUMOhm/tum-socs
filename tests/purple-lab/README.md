# Purple Team Lab (ephemeral, air-gapped)

A throwaway TUM-OpenSIEM stack for purple exercises. It lives under `tests/` so that no lab, mock or simulator code enters the production projects (AGENTS.md rule 4). Before any exercise, complete and sign the [Purple Team RoE](../../docs/legal/PURPLE_TEAM_ROE_TEMPLATE.md).

## Run one exercise

```bash
tests/purple-lab/run-lab.sh
```

It needs Docker with Compose v2 and `python3` with PyYAML. The script:

1. Runs `check-isolation.py` on the compose file and stops if the lab could reach or write production state.
2. Generates lab-only secrets for this run: ClickHouse password, ledger HMAC key, auth signing secret, receipt HMAC key and admin password. They are never written to disk.
3. Builds the SIEM image from this checkout, then starts ClickHouse, the SIEM and the two targets (Nginx and the OT honeypot).
4. Runs `exercise.mjs attack`, which sends attack-shaped traffic to the targets, then `exercise.mjs replay`, which sends what the targets logged, plus PHP-FPM and Spring Boot lines in their native formats, through the SIEM's raw-log decoders. It checks each line is decoded by the expected decoder, ingested and queryable, and reports which scenarios a rule detected.
5. Checks that the lab ledger holds the exercise's records.
6. Tears everything down and fails if any lab container, volume or network is left.

The exit code is 0 only if every step passes.

## Isolation

| Control | How |
| :--- | :--- |
| No network path out | One `internal: true` Docker network and no published ports, so nothing can reach the host, the LAN or the internet. |
| No production writes | The WORM ledger (`/app/tum_logs`) and ClickHouse data are tmpfs, and the database is `tum_siem_purple_lab`. No production volume, network or database name is used. |
| Distinct secrets | Generated per run. Ledger hashes and tokens from the lab never verify against production. |
| Detect, never block | Threat defense stays at its default, `AuditOnly`. |
| Synthetic tagging | Every event's payload starts with `[SYNTHETIC] exercise=<id>`, and its attributes carry `purple_exercise_id` and `synthetic=true`. Source addresses come from the RFC 5737 documentation ranges. |
| Ephemeral | `docker compose down --volumes` clears tmpfs and the network, and the script verifies nothing remains. |

CI runs `check-isolation.py`, so a change that breaks these rules fails the build before anyone runs the lab.

## Scenarios

| Scenario | Source | Decoder |
| :--- | :--- | :--- |
| SQL injection, path traversal | Raw HTTP requests to the `nginx` target; its own access log | `NginxAccessLogDecoder` |
| Modbus write (function 16) | A Modbus/TCP frame to `ot-honeypot`, which logs it as an OT collector record | `OtProtocolLogDecoder` |
| PHP webshell call | A PHP-FPM error-log line in its native format | `PhpFpmErrorLogDecoder` |
| Java JNDI lookup | A Spring Boot log line in its native format | `JavaSpringLogDecoder` |

The targets are real servers on the internal `lab` network, but nothing behind them is exploitable or actuated. Nginx serves its default page. The OT honeypot (`ot-honeypot.mjs`) answers Modbus like a PLC and keeps its registers in memory only. No deliberately vulnerable application is shipped. Add scenarios to `exercise.mjs`, and any further target to the compose file on the `lab` network only (`check-isolation.py` enforces this).

## Kubernetes

`k8s/networkpolicy.yaml` creates the `tum-purple-lab` namespace with a default-deny policy. Only traffic between pods in that namespace and to cluster DNS is allowed. It needs a CNI that enforces NetworkPolicy.

Install the chart into that namespace with `persistence.enabled=false` (the ledger becomes an emptyDir) and `clickhouse.database=tum_siem_purple_lab`. Tear down with `kubectl delete namespace tum-purple-lab`.

The chart's ClickHouse always uses a PVC. Its volume is deleted with the namespace only if the StorageClass reclaim policy is `Delete`. The Compose lab is the tested path.

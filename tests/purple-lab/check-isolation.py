# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

"""Static isolation check for the purple lab compose file. Runs in CI (no Docker needed) and before every lab run.

Fails when the lab could reach or write production state: a published port, a non-internal network, a named or
host volume other than the read-only lab scripts, the production ClickHouse database or volume names, a
ledger that is not tmpfs, or threat defense switched to blocking.
"""

import pathlib
import sys

import yaml

PRODUCTION_NAMES = ("tum_siem_worm_storage", "tum_siem_clickhouse_data", "tum_siem_clickhouse_logs", "tum-enterprise-mesh")
PRODUCTION_DB = "tum_siem"
LAB_DB = "tum_siem_purple_lab"
ALLOWED_BINDS = {"./exercise.mjs:/lab/exercise.mjs:ro", "./ot-honeypot.mjs:/lab/ot-honeypot.mjs:ro"}
# Keys that hand a container host access or pull in configuration this check never reads.
HOST_ACCESS_KEYS = ("privileged", "pid", "ipc", "userns_mode", "cap_add", "devices", "volumes_from", "extends", "extra_hosts", "security_opt", "cgroup_parent")


def problems(compose: dict) -> list[str]:
    out = []
    networks = compose.get("networks") or {}
    if not networks:
        out.append("no lab network declared (services would join the default bridge, which has egress)")
    for name, net in networks.items():
        if not (net or {}).get("internal"):
            out.append(f"network {name} is not internal")
        if (net or {}).get("external"):
            out.append(f"network {name} is external")
    if compose.get("volumes"):
        out.append("top-level named volumes are not allowed (lab state must be tmpfs)")

    services = compose.get("services") or {}
    for name, svc in services.items():
        if svc.get("ports"):
            out.append(f"{name} publishes ports")
        if svc.get("network_mode"):
            out.append(f"{name} sets network_mode")
        for key in HOST_ACCESS_KEYS:
            if svc.get(key):
                out.append(f"{name} sets {key}")
        if set(svc.get("networks") or []) - set(networks):
            out.append(f"{name} joins a network outside the lab")
        if not svc.get("networks"):
            out.append(f"{name} has no lab network")
        for vol in svc.get("volumes") or []:
            if vol not in ALLOWED_BINDS:
                out.append(f"{name} mounts {vol!r}")
        env = svc.get("environment") or {}
        if isinstance(env, list):
            env = dict(e.split("=", 1) for e in env)
        for key, value in env.items():
            text = str(value)
            if key.endswith("ClickHouse__Database") or key == "CLICKHOUSE_DB":
                if text != LAB_DB:
                    out.append(f"{name}: {key}={text} (must be {LAB_DB})")
            if "DefenseMode" in key or key == "TUM_DEFENSE_MODE":
                if text != "AuditOnly":
                    out.append(f"{name}: {key}={text} (lab must stay AuditOnly)")
        if any(n in str(svc) for n in PRODUCTION_NAMES):
            out.append(f"{name} references a production volume or network name")

    siem = services.get("siem") or {}
    if not any(str(t).startswith("/app/tum_logs") for t in siem.get("tmpfs") or []):
        out.append("siem ledger (/app/tum_logs) is not tmpfs")
    clickhouse = services.get("clickhouse") or {}
    if "/var/lib/clickhouse" not in (clickhouse.get("tmpfs") or []):
        out.append("clickhouse data is not tmpfs")
    return out


def demo() -> None:
    good = {
        "networks": {"lab": {"internal": True}},
        "services": {
            "clickhouse": {"networks": ["lab"], "tmpfs": ["/var/lib/clickhouse"], "environment": {"CLICKHOUSE_DB": LAB_DB}},
            "siem": {"networks": ["lab"], "tmpfs": ["/app/tum_logs:uid=1000"], "environment": {"Siem__Storage__ClickHouse__Database": LAB_DB}},
        },
    }
    assert problems(good) == [], problems(good)
    bad = yaml.safe_load(yaml.safe_dump(good))
    bad["services"]["siem"]["ports"] = ["5200:5200"]
    bad["services"]["siem"]["environment"]["Siem__Storage__ClickHouse__Database"] = PRODUCTION_DB
    bad["services"]["siem"]["volumes"] = ["tum_siem_worm_storage:/app/tum_logs"]
    bad["networks"]["lab"]["internal"] = False
    bad["services"]["siem"]["privileged"] = True
    bad["services"]["siem"]["pid"] = "host"
    found = " | ".join(problems(bad))
    for needle in ("publishes ports", "must be tum_siem_purple_lab", "mounts", "not internal", "production volume", "sets privileged", "sets pid"):
        assert needle in found, (needle, found)


if __name__ == "__main__":
    demo()
    allowed_base = pathlib.Path(__file__).resolve().parent
    raw_path = sys.argv[1] if len(sys.argv) > 1 else "docker-compose.yml"
    resolved_path = pathlib.Path(raw_path).resolve()
    if not resolved_path.is_relative_to(allowed_base):
        print(f"ISOLATION: compose path {resolved_path} must reside inside {allowed_base}", file=sys.stderr)
        sys.exit(1)
    with resolved_path.open(encoding="utf-8") as f:
        issues = problems(yaml.safe_load(f))
    for issue in issues:
        print(f"ISOLATION: {issue}", file=sys.stderr)
    if issues:
        sys.exit(1)
    print(f"Purple lab isolation check passed ({resolved_path}).")

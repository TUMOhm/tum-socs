#!/usr/bin/env python3
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""EI-VS Rule 5 reproducible benchmark (stdlib only).

Modes:
  ingest     Sealed-ingest latency/EPS against a running SIEM (POST /api/logs/ingest returns after the WORM
             seal, so every sample is a durable, disk-flushed acknowledgement, never a RAM-only burst). Runs a
             baseline phase and a phase with concurrent tum_hunter_ro queries, and checks the WORM p99
             degradation under hunter load stays below --max-degradation (default 20 %).
  hunt       ClickHouse hunt latency as the hunter user: the first run of each query (cold) and --repeat
             warm runs, p50/p90/p99 with bootstrap 95 % confidence intervals.
  detection  Runs the golden-corpus replay and adversarial mutation tests and reports precision/recall
             (the replay test fails on any false positive or missed attack) and the mutation bypass rate.
  selftest   Checks the statistics code.

Raw samples are written to --raw-dir (keep it outside Git). The Markdown report written to --report lists the
host disclosure, every raw file with its SHA-256 and ISO-8601 time, and the results.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import http.client
import json
import math
import os
import pathlib
import platform
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# ---------------------------------------------------------------- statistics


def percentile(values: list[float], p: float) -> float:
    """Linear-interpolated percentile (the common "type 7" definition), p in [0, 100]."""
    if not values:
        raise ValueError("no samples")
    s = sorted(values)
    k = (len(s) - 1) * p / 100.0
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def bootstrap_ci(values: list[float], p: float, resamples: int = 2000, seed: int = 20261202) -> tuple[float, float]:
    """95 % percentile-bootstrap confidence interval of the p-th percentile (seeded, so reports reproduce)."""
    rng = random.Random(seed)
    n = len(values)
    estimates = sorted(percentile([values[rng.randrange(n)] for _ in range(n)], p) for _ in range(resamples))
    return estimates[int(0.025 * resamples)], estimates[int(0.975 * resamples) - 1]


def summarize(values: list[float]) -> dict:
    out = {"n": len(values)}
    for p in (50, 90, 99):
        lo, hi = bootstrap_ci(values, p)
        out[f"p{p}"] = percentile(values, p)
        out[f"p{p}_ci95"] = (lo, hi)
    return out


def selftest() -> None:
    assert math.isclose(percentile([1, 2, 3, 4], 50), 2.5)
    assert percentile([5], 99) == 5
    assert percentile(list(range(101)), 90) == 90
    data = [float(i) for i in range(1, 1001)]
    lo, hi = bootstrap_ci(data, 50)
    assert lo <= percentile(data, 50) <= hi and hi - lo < 100, (lo, hi)
    assert bootstrap_ci(data, 99) == bootstrap_ci(data, 99)          # seeded: reproducible
    s = summarize(data)
    assert s["p50"] <= s["p90"] <= s["p99"]
    assert degradation(10.0, 11.9) < 0.2 and degradation(10.0, 12.5) > 0.2
    a = argparse.Namespace(hunters=2, max_degradation=0.2)
    base, loaded = summarize([10.0] * 100), summarize([11.0] * 100)
    ok_hunts = [{"http": 200}]
    assert "PASS" in verdict_line({"baseline": base, "hunter-load": loaded}, {"baseline": 0.0, "hunter-load": 0.0}, ok_hunts, a)
    assert "INVALID" in verdict_line({"baseline": base, "hunter-load": loaded}, {"baseline": 0.0, "hunter-load": 0.0}, [{"http": 401}], a)
    assert "INVALID" in verdict_line({"baseline": base, "hunter-load": None}, {"baseline": 0.0, "hunter-load": 1.0}, ok_hunts, a)
    assert "FAIL" in verdict_line({"baseline": base, "hunter-load": loaded}, {"baseline": 0.0, "hunter-load": 0.05}, ok_hunts, a)
    print("selftest ok")


def degradation(baseline_p99: float, loaded_p99: float) -> float:
    return (loaded_p99 - baseline_p99) / baseline_p99

# ---------------------------------------------------------------- evidence


def disclosure(args: argparse.Namespace) -> dict:
    mem = None
    try:
        if hasattr(os, "sysconf"):
            mem = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError):
        pass
    return {
        "time_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "os": platform.platform(),
        "cpu": platform.processor() or platform.machine(),
        "logical_cpus": os.cpu_count(),
        "memory_bytes": mem if mem is not None else "not available on this OS (state it)",
        "storage": args.storage,
        "disk_flush": "WORM ledger: write-through + fsync per seal (acknowledged only after it); ClickHouse: server defaults",
        "python": sys.version.split()[0],
    }


def write_raw(raw_dir: pathlib.Path, name: str, rows: list[dict]) -> dict:
    raw_dir.mkdir(parents=True, exist_ok=True)
    path = raw_dir / name
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"file": str(path), "sha256": digest, "written_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "rows": len(rows)}


def fmt(s: dict, unit: str = "ms") -> str:
    return " | ".join(f"p{p} {s[f'p{p}']:.1f} {unit} (95% CI {s[f'p{p}_ci95'][0]:.1f}–{s[f'p{p}_ci95'][1]:.1f})" for p in (50, 90, 99)) + f" | n={s['n']}"

# ---------------------------------------------------------------- ingest


def login(base: str, user: str, password: str) -> str:
    req = urllib.request.Request(base + "/api/auth/login", data=json.dumps({"username": user, "password": password}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)["token"]


def ingest_phase(base: str, token: str, seconds: int, eps: int, label: str, rows: list[dict] | None = None) -> list[dict]:
    """Appends to the caller's list as it goes, so an interrupted phase keeps the samples already taken."""
    rows = [] if rows is None else rows
    interval = 1.0 / eps
    end = time.monotonic() + seconds
    i = 0
    next_at = time.monotonic()
    while time.monotonic() < end:
        body = json.dumps({"eventName": "BENCH.EVENT", "clientIp": "192.0.2.1", "payloadSanitized": f"bench {label} {i}"}).encode()
        req = urllib.request.Request(base + "/api/logs/ingest", data=body, method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
        t0 = time.perf_counter()
        err = None
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                r.read()
        except (OSError, http.client.HTTPException) as e:   # URLError/HTTPError/timeouts/resets are OSError; dropped connections are HTTPException
            err = f"{type(e).__name__}: {e}"[:200]
        row = {"phase": label, "i": i, "ms": (time.perf_counter() - t0) * 1000, "ok": err is None, "t_utc": time.time()}
        if err:
            row["error"] = err   # so a client-side failure (e.g. no free local port) can be told apart from the SIEM
        rows.append(row)
        i += 1
        next_at += interval
        time.sleep(max(0.0, next_at - time.monotonic()))
    return rows


def hunter_load(ch: str, user: str, password: str, table: str, stop: threading.Event, sink: list[dict]) -> None:
    queries = [
        f"SELECT count() FROM {table} WHERE like(lowerUTF8(payload_sanitized), '%bench%')",
        f"SELECT client_ip, count() c FROM {table} GROUP BY client_ip ORDER BY c DESC LIMIT 20",
    ]
    i = 0
    while not stop.is_set():
        t0 = time.perf_counter()
        code, _ = ch_query(ch, user, password, queries[i % len(queries)])
        sink.append({"q": i % len(queries), "ms": (time.perf_counter() - t0) * 1000, "http": code})
        i += 1
        if code != 200:
            # Refused by the hunter quota/concurrency limit: back off instead of spinning, which would exhaust the
            # client's local ports and fail ingest requests for reasons that have nothing to do with the SIEM.
            stop.wait(0.1)


def ch_query(ch: str, user: str, password: str, sql: str) -> tuple[int, str]:
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    req = urllib.request.Request(ch.rstrip("/") + "/?readonly=1", data=sql.encode(), method="POST", headers={"Authorization": "Basic " + auth})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace")
        except (OSError, http.client.HTTPException):   # a truncated error body must not lose the status
            body = ""
        return e.code, body
    except (OSError, http.client.HTTPException) as e:
        return 0, str(e)


def require_env(*names: str) -> dict[str, str]:
    missing = [n for n in names if not os.environ.get(n)]
    if missing:
        sys.exit(f"set {', '.join(missing)} before running (nothing was measured)")
    return {n: os.environ[n] for n in names}


def run_ingest(args: argparse.Namespace) -> tuple[list[str], list[dict]]:
    env = require_env("BENCH_SIEM_PASSWORD", "BENCH_HUNTER_PASSWORD")   # before the baseline, so a typo costs nothing
    token = login(args.siem, args.user, env["BENCH_SIEM_PASSWORD"])
    base_rows = ingest_phase(args.siem, token, args.seconds, args.eps, "baseline")
    raw = [write_raw(args.raw_dir, "ingest-baseline.jsonl", base_rows)]   # kept even if the loaded phase dies
    stop, hunts = threading.Event(), []
    workers = [threading.Thread(target=hunter_load, args=(args.clickhouse, args.hunter_user, env["BENCH_HUNTER_PASSWORD"], f"{args.database}.{args.table}", stop, hunts), daemon=True)
               for _ in range(args.hunters)]
    loaded_rows: list[dict] = []
    try:
        for w in workers:
            w.start()
        ingest_phase(args.siem, token, args.seconds, args.eps, "hunter-load", loaded_rows)
    finally:
        stop.set()
        for w in workers:
            if w.is_alive():
                w.join(timeout=90)
        raw += [write_raw(args.raw_dir, "ingest-hunter-load.jsonl", loaded_rows), write_raw(args.raw_dir, "hunter-queries.jsonl", list(hunts))]

    lines = ["## Sealed ingest (WORM, disk-flushed acknowledgement)", ""]
    results, fail_rate = {}, {}
    for label, rows in (("baseline", base_rows), ("hunter-load", loaded_rows)):
        ok = [r["ms"] for r in rows if r["ok"]]
        failed = len(rows) - len(ok)
        fail_rate[label] = failed / len(rows) if rows else 1.0
        if not ok:
            results[label] = None
            lines.append(f"- **{label}**: no acknowledged request ({failed} failed)")
            continue
        span = rows[-1]["t_utc"] - rows[0]["t_utc"] if len(rows) > 1 else 1
        results[label] = summarize(ok)
        lines.append(f"- **{label}**: {fmt(results[label])} | achieved {len(ok) / span:.0f} acknowledged EPS (target {args.eps}) | {failed} failed ({fail_rate[label] * 100:.2f} %)")
    lines.append("")
    lines.append(verdict_line(results, fail_rate, hunts, args))
    lines += [f"Hunter queries run: {len(hunts)} ({sum(1 for h in hunts if h['http'] != 200)} refused or failed; refusals by the hunter limits are expected)", ""]
    return lines, raw


def verdict_line(results: dict, fail_rate: dict, hunts: list[dict], args: argparse.Namespace) -> str:
    """Failed requests are not latency samples, so they gate the verdict instead of silently leaving the p99."""
    if results.get("baseline") is None or results.get("hunter-load") is None:
        return "Verdict: **INVALID** (a phase had no acknowledged request)"
    if not any(h["http"] == 200 for h in hunts):
        return "Verdict: **INVALID** (no hunter query succeeded, so no hunter load was applied)"
    d = degradation(results["baseline"]["p99"], results["hunter-load"]["p99"])
    head = f"WORM p99 degradation under {args.hunters} concurrent hunter clients: {d * 100:.1f} % (limit {args.max_degradation * 100:.0f} %)"
    if fail_rate["hunter-load"] > fail_rate["baseline"]:
        return f"{head}: **FAIL** (more requests failed under hunter load: {fail_rate['hunter-load'] * 100:.2f} % vs {fail_rate['baseline'] * 100:.2f} %)"
    return f"{head}: **{'PASS' if d < args.max_degradation else 'FAIL'}**"

# ---------------------------------------------------------------- hunt latency


def run_hunt(args: argparse.Namespace) -> tuple[list[str], list[dict]]:
    password = require_env("BENCH_HUNTER_PASSWORD")["BENCH_HUNTER_PASSWORD"]
    queries = {
        "payload-substring": f"SELECT count() FROM {args.database}.{args.table} FINAL WHERE like(lowerUTF8(payload_sanitized), '%union select%')",
        "auth-failures-by-user": f"SELECT user_id, count() FROM {args.database}.{args.table} FINAL WHERE event_name = 'AUTH.FAILED' GROUP BY user_id ORDER BY 2 DESC LIMIT 50",
        "ip-24h": f"SELECT count() FROM {args.database}.{args.table} FINAL WHERE client_ip = '192.0.2.1' AND timestamp > now() - INTERVAL 1 DAY",
    }
    rows, lines = [], ["## ClickHouse hunt latency (tum_hunter_ro)", ""]
    for name, sql in queries.items():
        samples = []
        for i in range(args.repeat + 1):
            t0 = time.perf_counter()
            code, _ = ch_query(args.clickhouse, args.hunter_user, password, sql)
            ms = (time.perf_counter() - t0) * 1000
            rows.append({"query": name, "run": i, "cold": i == 0, "ms": ms, "http": code})
            if i > 0 and code == 200:
                samples.append(ms)
        cold = rows[-(args.repeat + 1)]
        lines.append(f"- **{name}**: cold {cold['ms']:.1f} ms (HTTP {cold['http']}); warm {fmt(summarize(samples)) if samples else 'no successful runs'}")
    lines += ["", "Cold is the first run in this session; server caches are not dropped (that needs an administrator), so treat it as an upper bound of a warm server, not a cold start.", ""]
    return lines, [write_raw(args.raw_dir, "hunt-latency.jsonl", rows)]

# ---------------------------------------------------------------- detection quality


def run_detection(args: argparse.Namespace) -> tuple[list[str], list[dict]]:
    corpus = [json.loads(l) for l in pathlib.Path(args.repo, "tests/Tum.Log.Tests/Fixtures/golden-corpus.jsonl").read_text(encoding="utf-8").splitlines()
              if l.strip() and '"_comment"' not in l]
    attacks = sum(1 for c in corpus if c["kind"] == "attack")
    benign = len(corpus) - attacks
    classes = ("GoldenCorpusReplayTests", "AdversarialEvasionHarnessTests")
    try:
        proc = subprocess.run(["dotnet", "test", str(pathlib.Path(args.repo, "tests/Tum.Log.Tests")), "-p:LangVersion=12",
                               "--filter", "|".join(f"FullyQualifiedName~{c}" for c in classes),
                               "--logger", "console;verbosity=detailed"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
        out = proc.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        out = f"could not run the tests: {e}"

    # Count executed tests per class from the per-test lines, so a filter matching nothing never reads as a pass.
    counts = {c: {"Passed": 0, "Failed": 0} for c in classes}
    for verdict, name in re.findall(r"^\s+(Passed|Failed) [\w.]*\.(\w+)\.\w+", out, re.MULTILINE):
        if name in counts:
            counts[name][verdict] += 1
    # Precision/recall rests on the corpus replay test itself, not on any other test in its class.
    replay = {"Passed": 0, "Failed": 0}
    for verdict in re.findall(r"^\s+(Passed|Failed) [\w.]*\.GoldenCorpusReplayTests\.Golden_Corpus_Attacks_Match_Their_Rules_And_Benign_Traffic_Raises_Nothing\b", out, re.MULTILINE):
        replay[verdict] += 1
    replay_ok = replay["Passed"] > 0 and replay["Failed"] == 0
    bypass = re.findall(r"^\s*([\w-]+): (\d+)/(\d+) bypassed \((\d+(?:\.\d+)?)% bypass", out, re.MULTILINE)
    lines = ["## Detection quality (golden corpus + adversarial mutations)", ""]
    for c in classes:
        lines.append(f"- {c}: {counts[c]['Passed']} passed, {counts[c]['Failed']} failed" + (" (**not run**)" if sum(counts[c].values()) == 0 else ""))
    lines.append(f"- Corpus: {attacks} attack and {benign} benign entries. "
                 + (f"Replay passed: precision 1.00, recall 1.00 (TP {attacks}, FP 0, FN 0, TN {benign})" if replay_ok
                    else "No precision/recall stated: the replay test did not run and pass (see the raw test log)"))
    for target, bypassed, cases, pct in bypass:
        lines.append(f"- Mutation coverage ({target}): {int(cases) - int(bypassed)}/{cases} mutated cases detected ({100 - float(pct):.1f} %), {bypassed} known bypasses tracked in the baseline")
    lines.append("")
    raw = [write_raw(args.raw_dir, "detection-test-log.jsonl", [{"line": l} for l in out.splitlines()])]
    return lines, raw

# ---------------------------------------------------------------- main


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["ingest", "hunt", "detection", "selftest"])
    ap.add_argument("--siem", default="http://127.0.0.1:5200")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--clickhouse", default="http://127.0.0.1:8123")
    ap.add_argument("--hunter-user", default="tum_hunter_ro")
    ap.add_argument("--database", default="tum_siem")
    ap.add_argument("--table", default="tum_security_logs", help="SIEM log table (Siem:Storage:ClickHouse:Table)")
    ap.add_argument("--eps", type=int, default=200)
    ap.add_argument("--seconds", type=int, default=300)
    ap.add_argument("--hunters", type=int, default=2)
    ap.add_argument("--repeat", type=int, default=30)
    ap.add_argument("--max-degradation", type=float, default=0.20)
    ap.add_argument("--storage", default="undeclared (state the disk model and filesystem)")
    ap.add_argument("--repo", default=str(pathlib.Path(__file__).resolve().parents[2]))
    ap.add_argument("--raw-dir", type=pathlib.Path, default=pathlib.Path.home() / "tum-bench-raw")
    ap.add_argument("--report", type=pathlib.Path)
    args = ap.parse_args()

    raw_base = args.raw_dir.resolve()
    report_path: pathlib.Path | None = None
    if args.report:
        report_path = args.report.resolve()
        allowed_bases = (
            pathlib.Path.cwd().resolve(),
            raw_base,
            pathlib.Path(args.repo).resolve(),
            pathlib.Path(tempfile.gettempdir()).resolve(),
        )
        if not any(report_path.is_relative_to(base) for base in allowed_bases):
            raise ValueError(f"--report path {report_path} must reside under cwd, --raw-dir, --repo, or temp directory")

    if args.mode == "selftest":
        selftest()
        return 0

    args.raw_dir = args.raw_dir / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines, raw = {"ingest": run_ingest, "hunt": run_hunt, "detection": run_detection}[args.mode](args)
    d = disclosure(args)
    report = [f"# EI-VS Rule 5 benchmark: {args.mode}", "", "## Host disclosure", ""]
    report += [f"- {k}: {v}" for k, v in d.items()]
    report += ["", *lines, "## Raw evidence (kept outside Git)", "", "| File | SHA-256 | Written (UTC) | Rows |", "| :--- | :--- | :--- | ---: |"]
    report += [f"| `{pathlib.Path(r['file']).name}` | `{r['sha256']}` | {r['written_utc']} | {r['rows']} |" for r in raw]
    text = "\n".join(report) + "\n"
    if report_path is not None:
        report_path.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

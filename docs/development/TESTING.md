# Testing, Verification & Benchmark Policy (`IMPLEMENTED`)

- **Governance Baseline:** [EI-VS v2.0.0 Rule 5](../../GEMINI.md) · [AGENTS.md](../../AGENTS.md)

---

## 1. Local Pre-PR Verification Gates

Every change must pass the applicable suite cleanly before opening or merging a Pull Request:

### Backend & Clean Architecture (`.NET 8.0 LTS`)

```powershell
dotnet build Tum.Socs.sln -c Release
dotnet test Tum.Socs.sln --configuration Release --no-build
```

- Baseline on `develop`: **454 / 454 tests passing** in `Tum.Log.Tests`, including:
  - `CleanArchitectureTests` (`5` architecture boundary tests)
  - `TamperProofLogChainBoundedWindowTests`, `LedgerHashVersionTests`, `LedgerPiiScrubberTests`
  - `ClickHouseStorageWiringTests`, `ClickHouseQueryTests`, `ClickHouseSinkAdapterTests`
  - `SyslogListenerTests` (UDP/TCP RFC 5426/6587 framing & bounded drain)
  - `RbacPermissionsTests`, `OAuth2OidcTests`, `PostgresControlPlaneTests`, `WebAuditTests`

### Frontend (`Tum.Siem.Web`)

```powershell
Push-Location Tum.Siem.Web
npm run lint
npx tsc -b --noEmit
npm run build
Pop-Location
```

---

### Kernel eBPF probes (Linux, privileged container)

CI runners cannot load eBPF programs, so `KernelProbeTests`' live tests return immediately unless `TUM_TEST_EBPF=1`.
On any Docker host whose kernel has BTF (Docker Desktop's WSL2 kernel does), run them in a privileged container:

```powershell
docker build -t tum-ebpf-test tests/ebpf
docker run --rm --privileged --user root --pid=host -v /sys:/sys -v "${PWD}:/src:ro" tum-ebpf-test sh /src/tests/ebpf/run-live.sh
```

The benchmark test prints received/lost kernel events for 20,000 file creations. It is a development check of the
probe path on that machine, not a production capacity figure (see section 3).

## 2. Automated CI & Security Workflows (`.github/workflows/`)

| Workflow | Trigger | Jobs & Gates |
| :--- | :--- | :--- |
| **`ci.yml`** | `push` & `pull_request` targeting `main`, `develop` | `Build & Test (.NET 8.0 LTS)` (required status check), `Lint, Typecheck & Build (Tum.Siem.Web)`, `Helm, Scripts & Stress Harness Validation`, NuGet/npm vulnerability audit checks. |
| **`security.yml`** | `push`, `pull_request` (`main`, `develop`), weekly `schedule` | `CodeQL (csharp)`, `CodeQL (javascript-typescript)`, `CodeQL (actions)`, `Trivy Filesystem, Secrets & Config Scan`, `Trivy Container Image Scan` (builds full `Dockerfile` and scans image). |

---

## 3. EI-VS Rule 5 Benchmark & Telemetry Honesty Rules

1. **In-Memory vs Disk-Flushed Separation:** Micro-benchmarks (`TumSiemThroughputBenchmarkTests`, `TumRingBufferBurstCycleTests`) measure RAM-only `Channel` throughput and MUST NEVER be cited as sustained production disk-flushed ingestion capacity.
2. **Reproducible Evidence Requirements:** Any published production EPS or latency claim requires:
   - Reproducible benchmark script (`tests/benchmarks/`).
   - Hardware specification (CPU model, core count, RAM, NVMe IOPS, filesystem & write-flush semantics).
   - Warm-up duration, sample duration, `p50` / `p90` / `p99` percentiles, and 95% confidence intervals stored as SHA-256 checksummed external artifacts rather than raw dumps in Git.

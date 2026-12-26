# Development Setup Guide (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · Verified against `global.json`, `Tum.Socs.sln`, `docker-compose.yml`, and `Tum.Siem.Server/appsettings.json`.

---

## 1. Prerequisites

| Tool | Required Version | Verification Command |
| :--- | :--- | :--- |
| **.NET SDK** | `.NET 8.0.428` (`global.json` pins `8.0.428`, `rollForward: latestPatch`) | `dotnet --version` |
| **Node.js & npm** | Node `>= 22.12.0` (`^20.19.0 \|\| >=22.12.0` required by Vite 8 / `@vitejs/plugin-react`; CI uses Node `22`) | `node --version` |
| **Git** | `2.40+` | `git --version` |
| **Docker & Compose** *(optional)* | Docker `24+` with Compose v2 (required for ClickHouse / container stack) | `docker compose version` |

> **Note:** `.NET 8.0` reached EOL on `2026-11-10`; SDK `8.0.428` (runtime `8.0.34`) is the final .NET 8 baseline used while a future `.NET 10 LTS` migration is planned.

---

## 2. Clone & Backend Build

```bash
git clone https://github.com/TUMOhm/tum-socs.git
cd tum-socs
dotnet restore Tum.Socs.sln
dotnet build Tum.Socs.sln -c Release
dotnet test Tum.Socs.sln --configuration Release --no-build
```

### Running `Tum.Siem.Server` Locally

```bash
dotnet run --project Tum.Siem.Server --launch-profile Tum.Siem.Server
```

The `Tum.Siem.Server` launch profile (`Tum.Siem.Server/Properties/launchSettings.json`) binds `https://localhost:5001;http://localhost:5000` with `ASPNETCORE_ENVIRONMENT=Development` (Swagger enabled).

Or run ClickHouse alongside the containerized server via Docker Compose:

```bash
export CLICKHOUSE_PASSWORD="change-me-strong-password"
docker compose up -d
```

- **Server HTTP Endpoint:** `http://localhost:5200` (Docker Compose / default appliance binding; Swagger UI available in Development)
- **Swagger outside Development:** disabled by default (`/swagger` returns 404). Set `Siem:Api:EnableSwagger=true` (env `Siem__Api__EnableSwagger=true`, Helm `siemConfig.enableSwagger`) to serve it; it then requires an authenticated Administrator Bearer token. Browsers do not attach that token to a plain navigation, so opening `/swagger` in a browser tab returns 401. Fetch the spec with the token and browse it locally instead:

  ```bash
  # Keep the password and token out of process arguments and shell history: hidden prompt, the password reaches jq
  # and curl on stdin (printf is a shell builtin), and the bearer header lives in a private directory.
  SWAGGER_DIR=$(mktemp -d)          # mode 700: other local users cannot read anything inside
  if [ -z "$SWAGGER_DIR" ] || [ ! -d "$SWAGGER_DIR" ]; then echo "mktemp -d failed; stopping before login" >&2; else
  read -rs -p 'Admin password: ' SIEM_PW; echo
  printf '%s' "$SIEM_PW" | jq -Rs '{username: "admin", password: .}' \
    | curl -fsS -X POST https://siem.example/api/auth/login -H 'Content-Type: application/json' -d @- \
    | jq -r '"Authorization: Bearer " + .token' > "$SWAGGER_DIR/auth-header"
  unset SIEM_PW
  curl -fsS -H @"$SWAGGER_DIR/auth-header" https://siem.example/swagger/v1/swagger.json \
    | jq '.servers = [{"url": "https://siem.example"}]' > "$SWAGGER_DIR/openapi.json"   # "Try it out" targets the SIEM, not :8081
  chmod 644 "$SWAGGER_DIR/openapi.json"   # the container's nginx user must read it; the 700 directory still hides it
  # Loopback only, and mount just the spec file: the spec is Admin-gated on the server.
  # CORS=false: the image otherwise sends Access-Control-Allow-Origin: *, letting any page read the local spec.
  # Detached, so this shell stays free for the token step below.
  docker run -d --rm --name siem-swagger-ui -p 127.0.0.1:8081:8080 -e CORS=false -e SWAGGER_JSON=/spec/openapi.json \
    -v "$SWAGGER_DIR/openapi.json:/spec/openapi.json:ro" swaggerapi/swagger-ui
  fi
  ```

  Then open `http://localhost:8081`. For "Try it out", click **Authorize** and paste the value printed by `cut -d' ' -f2- "$SWAGGER_DIR/auth-header"` (it includes the `Bearer ` prefix, which this API-key header scheme needs); the server's CORS policy must allow that origin. Run these in the same shell (`SWAGGER_DIR` is not exported). When you are done: `docker stop siem-swagger-ui; rm -rf "$SWAGGER_DIR"`.
- **Syslog Listener (Container):** Host `514` (UDP/TCP) mapped to container non-root `5514` (`Siem__Syslog__UdpPort` / `Siem__Syslog__TcpPort`)

---

## 3. Frontend Setup (`Tum.Siem.Web`)

```bash
cd Tum.Siem.Web
npm ci
npm run dev      # Vite dev server at http://localhost:5173
```

> **Vite Proxy Requirement:** `Tum.Siem.Web/vite.config.ts` proxies `/api`, `/oauth2`, and `/.well-known` to `https://localhost:5001` (served by `dotnet run --project Tum.Siem.Server --launch-profile Tum.Siem.Server`). If you run Docker Compose (`http://localhost:5200`), access the Console directly at `http://localhost:5200` rather than Vite `:5173` unless the proxy target is updated.

Before pushing frontend edits, run the full Web verification suite:

```bash
npm run lint
npx tsc -b --noEmit
npm run build
```

> **Note:** Production static assets are served from `Tum.Siem.Server/wwwroot/` inside Docker builds (`Dockerfile` Stage 1 copies compiled bundle into Stage 2).

---

## 4. Key Configuration & Environment Variables

| Variable / Section | Default / Behavior | Notes |
| :--- | :--- | :--- |
| `Siem:StorageDirectory` | `./tum_logs` | Directory for WORM `tumlog_*.jsonl`, atomic JSON registries, and `.replication/` checkpoints. |
| `Siem:RecentEntryCacheSize` | `10000` | Bounds in-memory recent log window in RAM (`TamperProofLogChain`). |
| `ConnectionStrings:AppDatabase` | *(unset -> atomic JSON)* | Enables PostgreSQL control-plane durability (`PostgresControlPlaneStore`). |
| `Siem:Storage:ClickHouse:Endpoint` | *(unset -> JSONL/in-memory)* | Enables async ClickHouse replication & `ILogQueryStore` query pushdown. External non-private `http://` with credentials is rejected (`AllowInsecureTransport=true` is permitted only on private/in-cluster networks). |
| `Siem:Syslog:UdpPort` / `TcpPort` | *(unset -> disabled)* | Enables `SyslogListenerService` on specified ports (`0` binds ephemeral port in tests). |
| `TUM_AUTH_SECRET` / `Auth:SigningKey` | Ephemeral CSPRNG key if unset | Explicit 256-bit+ signing key recommended across restarts / multi-instance deployments. |
| `TUM_REQUIRE_TLS` | `false` | When `true`, start-up fails closed unless every listening URL is `https://` (no `http://` entry in `ASPNETCORE_URLS`, `--urls` or `Kestrel:Endpoints`) and the TLS certificate paths exist. |

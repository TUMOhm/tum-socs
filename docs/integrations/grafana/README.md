# Grafana Integration (Infinity Data Source)

TUM-OpenSIEM exposes a scoped, read-only JSON telemetry API that Grafana can query directly using the **Infinity** (`yesoreyeram-infinity-datasource`) plugin without any external proxy.

## Endpoints Used

| Panel / Purpose | Endpoint | Required Scope |
| --- | --- | --- |
| Summary snapshot & alert counters | `GET /api/telemetry/summary` | `radar:read` |
| Recent events table | `GET /api/telemetry/query?q=...&fromUtc=...&toUtc=...&limit=100` | `logs:read` |

## 1. Create a Read-Only API Key

Create a key with only `logs:read` and `radar:read` scopes (requires `settings:manage`). On multi-tenant deployments where strict tenant isolation is required, grant only `logs:read` (see [Tenant Scoping](#tenant-scoping) below):

```bash
curl -sS -X POST "https://<siem-host>/api/telemetry/keys" \
  -H "Authorization: Bearer <admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "grafana-telemetry",
    "scopes": ["logs:read", "radar:read"],
    "expiresInDays": 90
  }'
```

Copy the returned `plaintextKey` (`tum_ro_...`). It is shown only once.

## 2. Configure Grafana Infinity Data Source

1. Install the **Infinity** plugin (`yesoreyeram-infinity-datasource`) in Grafana.
2. Go to **Connections → Data sources → Add data source → Infinity**.
3. Under **URL / Base URL**, set your TUM-OpenSIEM server origin (for example `https://siem.example.internal`).
4. Under **Authentication / HTTP Headers**, add a **secure custom HTTP header**:
   - **Header name:** `X-Api-Key`
   - **Header value:** `<your tum_ro_... key>`
   (Alternatively, you can pass `Authorization: Bearer <your tum_ro_... key>` as a secure header.)
5. Under **Security / Allowed hosts**, add your SIEM HTTPS origin (for example `https://siem.example.internal`). Setting **Base URL** does not populate **Allowed hosts**, and Infinity rejects queries with secure headers when **Allowed hosts** is empty.
6. Save & test the data source.

## 3. Import the Dashboard

1. In Grafana, go to **Dashboards → New → Import**.
2. Upload `docs/integrations/grafana/tum-opensiem-telemetry.json`.
3. Select the Infinity data source you created in step 2.
4. Use the Grafana time picker (`fromUtc` / `toUtc`) and the **Query** variable (`*` by default) to filter recent events.

## Tenant Scoping

- **`/api/telemetry/query`:** Scoped to the `tenantId` of the user who created the read-only API key (`tum_ro_...`). A key from one tenant cannot query another tenant's log events.
- **`/api/telemetry/summary` (Limitation):** Returns a current server-wide snapshot from the singleton `ThreatAnalyticsEngine` without per-tenant filtering. On a shared multi-tenant server (`Siem:Tenancy:Enabled=true`), a `radar:read` key can observe aggregate counters from other tenants. Tenant-scoped `/api/telemetry/summary` responses require a server version that includes tenant-scoped analytics; until upgraded, do **not** rely on `/api/telemetry/summary` for tenant-isolated Grafana data sources, and omit `radar:read` and remove the summary panels if strict multi-tenant isolation is required.

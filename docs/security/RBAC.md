# RBAC, Permission Scopes & Tenant Isolation

- **Status:** `IMPLEMENTED` (39 granular permissions, Permission Groups, server/UI gates) · **`PLANNED`** (Multi-Tenant Isolation / `TenantId`)
- **Source Reference:** [`Tum.Siem.Domain/Authorization/SiemPermissions.cs`](../../Tum.Siem.Domain/Authorization/SiemPermissions.cs) · `AuthService.cs` · `RbacPermissionsTests.cs`

---

## 1. Canonical Roles & Default Permission Inheritance

`AuthService` binds three built-in role templates (`Administrator`, `SOCAnalyst`, `ComplianceAuditor`), combines them with Permission Group grants (`groups:manage`), and allows explicit per-user overrides (`users_registry.json` or PostgreSQL `permissions_json`):

| Role | Default Scope & Responsibilities | Default Restrictions (Before Overrides / Groups) |
| :--- | :--- | :--- |
| **`Administrator`** | Full grant of all **39** `SiemPermissions` across system configuration, user/group management, OIDC, AI setup, integrations, Sigma rules, and operations. | Protected against self-deletion and deletion/demotion of the last active Administrator (fail-closed `400`). |
| **`SOCAnalyst`** | Operational monitoring, log ingestion/query, incident triage (`incidents:read/write`), Sigma read/sandbox (`rules:read`), posture scans, agents read, AI analysis (`ai:analyze`), autonomous hunts (`hunting:run`), OT baselines and alerts (`ot:read`). | Default template omits user/group administration, alert channels, system settings, OIDC, AI config, and destructive deletions unless granted via groups/overrides. |
| **`ComplianceAuditor`** | Read-only radar/logs/incidents/rules/posture + Compliance read (`compliance:read`) + Web Activity Audit read & export (`audit:read`, `audit:export`). | Default template omits log ingestion, settings/rule mutations, infra/connectors, and account management unless an administrator adds explicit overrides or group memberships. |

---

## 2. Complete 39-Permission Catalog (`SiemPermissions`)

| Module | Permission Code | Default Roles |
| :--- | :--- | :--- |
| **Radar & Graph** | `radar:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| **Log Explorer & Ingest** | `logs:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `logs:ingest` | `Administrator`, `SOCAnalyst` |
| **Incidents** | `incidents:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `incidents:write` | `Administrator`, `SOCAnalyst` |
| | `incidents:delete` | `Administrator` |
| **Detection Rules** | `rules:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `rules:write`, `rules:delete` | `Administrator` |
| | `purple:operate` (enable AI-suggested and purple-synthesized rules) | `Administrator` |
| **Log Decoders** | `decoders:read` | `Administrator`, `SOCAnalyst` |
| **Posture & CVE** | `posture:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `posture:scan` | `Administrator`, `SOCAnalyst` |
| **Endpoint Agents** | `agents:read` | `Administrator`, `SOCAnalyst` |
| | `agents:manage`, `agents:delete` | `Administrator` |
| **AI Analyzer** | `ai:analyze` | `Administrator`, `SOCAnalyst` |
| | `ai:configure` | `Administrator` |
| **Threat Hunting** | `hunting:run` | `Administrator`, `SOCAnalyst` |
| **OT Hygiene & Drift** | `ot:read` | `Administrator`, `SOCAnalyst` |
| | `ot:manage` | `Administrator` |
| **Compliance & Audit** | `compliance:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `compliance:write` | `Administrator` |
| | `audit:read`, `audit:export` | `Administrator`, `ComplianceAuditor` |
| **Cloud & Docker** | `integrations:read`, `integrations:operate` | `Administrator` |
| **Deployment & Infra** | `deployment:read`, `infra:operate` | `Administrator` |
| **Administration** | `users:read`, `users:manage`, `users:delete`, `groups:manage` | `Administrator` |
| | `alerts:read`, `alerts:manage`, `alerts:delete` | `Administrator` |
| | `settings:read`, `settings:manage`, `oidc:manage` | `Administrator` |

---

## 3. Permission Scope & Tenant Isolation

### Current Scope & Enforcement Model (`IMPLEMENTED`)
Every permission above operates at **Single-Tenant Instance Scope**:
- **Local HMAC Bearer Tokens:** Tokens do not embed static permission claims; `BearerTokenAuthenticationHandler` resolves effective permissions live from `AuthService` and materializes `permission` claims onto the `ClaimsPrincipal` checked by server-side `SiemPermissions` policies. *(Resolution semantics: if explicit per-user permissions are configured on an account, that list **replaces** the built-in role template rather than adding to it; Permission Group memberships are then **unioned/added** on top.)*
- **RS256 OIDC Access Tokens:** Claims in validated OIDC JWTs are evaluated against the same ASP.NET Core authorization policies and mirrored in `Tum.Siem.Web` route guards.
- **Agent Ingest Endpoints:** Anonymous ingestion routes (`AgentIngestController`, `AgentsController.Heartbeat`, `EndpointDepthController`) bypass user permission policies and authenticate instead via constant-time `X-Agent-Token` hash verification.

### Multi-Tenant Isolation Model (`PARTIAL`, store per tenant, behind `Siem:Tenancy:Enabled`)
Each tenant gets its own stores. With `Siem:Tenancy:Enabled=false` (the default) only the `default` tenant exists and nothing changes.

Built (`TenantIsolationTests.cs`):
1. **Identity claim binding:** every local account has a `TenantId` (JSON registry and Postgres `app_users.tenant_id`, default `default`). `BearerTokenAuthenticationHandler` adds a server-side `tum_tenant` claim from the account record, never from the request. Federated (external IdP) sessions belong to `default`.
2. **WORM ledger per tenant:** `TenantRoutedLedger` sends every `ITamperProofLogStorage` call to the caller's tenant chain: `default` keeps `{StorageDirectory}`, other tenants get `{StorageDirectory}/tenants/{tenant_id}/` with their own hash chain. Tenant ids are `^[a-z0-9][a-z0-9-]{0,31}$`; anything else fails closed. Purge is a default-tenant operation.
3. **Tenant-scoped administration:** a tenant admin creates accounts only in its own tenant, cannot update or delete accounts of other tenants, sees only its tenant's users, and cannot change the shared permission groups. Only `default`-tenant admins pick another tenant.
4. **Agent binding:** an agent belongs to the tenant that enrolled it (`endpoint_agents.tenant_id`). Its anonymous `X-Agent-Token` requests (events, inventory, FIM snapshots) run in that tenant (`TenantScope`), and its inventory, FIM snapshots, groups and CVE scans are stored under that tenant (`TenantRouter<IEndpointDepthService>`), so its events go to that tenant's ledger; a tenant sees and revokes only its own agents.
5. **Incidents and alert channels:** `TenantRouter` gives each tenant its own service instance with its own store: files under `tenants/{tenant_id}/`, or the Postgres schema `tenant_{tenant_id}` with each `-` replaced by `_` (tenant `team-a` uses `tenant_team_a`; created on first use, `search_path` pinned to it). Alerts from a tenant's events go to that tenant's channels.
6. **Detection state:** one shared Sigma rule catalog (rule changes apply to every tenant), but correlation windows and risk-engine state are per tenant, so one tenant's events never complete another tenant's correlation. A new tenant engine starts without correlation warm-up.
7. **AI provider configuration:** each tenant has its own provider settings and analysis history (`TenantRouter<IAiThreatAnalyzerService>`).
8. **Syslog by sender range:** `Siem:Syslog:TenantSources` (a list of `{ Cidr, TenantId }`) assigns senders to tenants, most specific range first; unmatched senders go to `default`. Invalid ranges or tenant ids stop startup.
9. **ClickHouse table per tenant:** each tenant ledger replicates into `{table}_t_{tenant_id}`, again with `-` as `_` (checkpoint in the tenant directory, picked up while running), and a tenant's `/api/logs/query` reads only its own table.
10. **OT drift and OT telemetry:** each tenant has its own OT drift detector (`TenantOtDrift`): baselines, door state and drift alerts never mix, and `/api/ot/drift` reads and resets only the caller's devices. Baselines persist per tenant (`tenants/{tenant_id}/ot/drift_baselines.json`, or the tenant's Postgres schema). Decoded OT samples go to `ot_telemetry_metrics_t_{tenant_id}` (a batch never mixes tenants). Alerts raised in the background keep the tenant of the event that raised them.

Known limits (Level 2 review before enabling for untrusted tenants):
1. **Other background ingestion:** listeners other than syslog and agents (no tenant credential) write to `default`.

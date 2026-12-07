# n8n-nodes-tum-opensiem

n8n nodes for TUM-OpenSIEM SOAR playbooks. Approval, the OT actuation lock and the WORM audit stay in TUM-OpenSIEM; n8n runs the action.

| Node | What it does |
| :--- | :--- |
| **TUM-OpenSIEM Trigger** | Webhook that starts the workflow only when `X-Tum-Signature` matches the exact body and `X-Tum-Timestamp` is within 300 s. Anything else gets `401` and starts nothing. |
| **TUM-OpenSIEM** (Report outcome) | Sends `POST {SIEM}/api/soar/runs/{runId}/callback` with `{deliveryId, status, detail}`, signed the same way. It refuses any path other than `/api/soar/runs/{id}/callback`. |

The **TUM-OpenSIEM SOAR** credential holds the SIEM base URL and the signing key. The key is the same value as `Siem:SoarWebhookSigningKey` on the server. The protocol is described in [INCIDENT_MANAGEMENT.md](../../docs/features/INCIDENT_MANAGEMENT.md#signed-webhooks-idempotency-and-callbacks-implemented-n8n-community-node-implemented).

## Install (self-hosted n8n)

The package has no dependencies and no build step. Install it from this folder into n8n's custom-nodes directory, then restart n8n:

```sh
mkdir -p ~/.n8n/custom && cd ~/.n8n/custom
npm install /path/to/tum-socs/integrations/n8n-nodes-tum-opensiem
```

In Docker, mount the folder and set `N8N_CUSTOM_EXTENSIONS` to it.

## Use

1. Import [`examples/soar-block-indicator.workflow.json`](examples/soar-block-indicator.workflow.json). It chains Trigger → your action → Report Outcome.
2. Create the **TUM-OpenSIEM SOAR** credential.
3. Put the trigger's production URL in the playbook's webhook step.
4. `deliveryId` (`{runId}.{stepIndex}`) is the same on every retry of a step. Drop a repeat before acting twice.
5. Report `failed` when the action fails: the run then turns `failed` in the console.

## Test

```sh
npm test   # node --test; uses the server's signature test vector, no n8n download needed
```

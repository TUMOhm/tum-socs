# AI Guard SDK & Telemetry (`IMPLEMENTED`: .NET client + server endpoint)

- **Code References:** `Tum.Log/Infrastructure/TumAiGuard.cs` (client), `Tum.Siem.Server/Controllers/AiGuardController.cs`, `Tum.Siem.Application/Contracts/Ingestion/AiGuardEventDto.cs`
- **Tests:** `tests/Tum.Log.Tests/AiGuardTelemetryTests.cs`

An app-level AI guard SDK checks each prompt, response or tool call locally (PII, prompt-injection signals), applies its mode, then sends one async event here. The server never trusts the SDK's redaction: the preview is sanitized again by `TumPiiSanitizer` before it is sealed in the WORM ledger, and central Sigma rules (`rules/ai_security/`) evaluate it like any other telemetry.

## .NET client (`Tum.Log`)

```csharp
var http = new HttpClient { BaseAddress = new Uri("https://siem.example/"), Timeout = TimeSpan.FromSeconds(2) };
http.DefaultRequestHeaders.Authorization = new("Bearer", logsIngestToken);
var guard = new TumAiGuard(http, "billing-assistant", AiGuardMode.Redact);

var check = await guard.CheckAsync(userPrompt, "prompt", model: "gpt-x");
if (check.Blocked) return Refuse();
await llm.SendAsync(check.Text);   // masked in Redact/Block mode
```

- `Monitor` reports only; `Redact` masks PII; `Block` also refuses text with prompt-injection signals.
- What is sent: a SHA-256 of the original, the PII categories and injection signals found, and a preview (at most 2,000 characters) masked by a default `TumPiiSanitizer` with every rule on, whatever sanitizer the app passes for its own redaction. The preview masks recognized PII only; other text is sent as is. Pass `sendPreview: false` to send no preview (server-side Sigma then sees only the signals).
- If the SIEM is unreachable the local decision still stands and `Reported` is `false`.

## Endpoint

`POST /api/ai-guard/events` with a `logs:ingest` bearer token. Returns `202 Accepted` with `IngestLogResponse` (`logId`, `sigmaMatchesCount`, `piiRedacted`, ...) or `400` with a `ProblemDetails` naming the bad field.

## Event schema (JSON, camelCase)

| Field | Type | Rules |
| :--- | :--- | :--- |
| `app` | string | Required. 1-64 of `A-Z a-z 0-9 . _ : -`. Stored as `ApplicationName = ai-guard:{app}`. |
| `sdkVersion` | string? | Free text. |
| `direction` | string | `prompt`, `response` or `tool_call`. |
| `mode` | string | `monitor`, `redact` or `block`. |
| `decision` | string | `allowed`, `redacted` or `blocked`. Only `block` mode can send `blocked`. |
| `model`, `tool` | string? | At most 128 characters each. |
| `piiCategories` | string[] | At most 20. Each must be a `PiiType` name (e.g. `EmailAddress`, `ThaiNationalId`). |
| `injectionSignals` | string[] | At most 20 short labels (same charset as `app`), e.g. `ignore-previous-instructions`. |
| `contentSha256` | string? | 64 hex characters: hash of the original text, for correlation without content. |
| `preview` | string? | At most 2,000 characters, already redacted by the SDK; re-sanitized on the server. |
| `latencyMs` | number? | SDK check latency. |
| `timestampUtc` | string? | ISO 8601; defaults to server receive time. |

## Mapping to the ledger

- `EventName` = `AI.GUARD.PROMPT` / `AI.GUARD.RESPONSE` / `AI.GUARD.TOOL_CALL`; `StandardAction` = `AI_GUARD_{DECISION}`.
- Severity `High` and category `SecurityThreat` when there are injection signals or the decision is `blocked`; `Medium` when redacted or PII was found; otherwise `Information`.
- The payload is a `key=value` summary with the preview last. `=` inside values or the preview becomes `≡`, so preview text cannot forge summary fields.

## Not built yet

SDKs for other languages (any client can post the schema above), and client-side batching/retry: one request per check.

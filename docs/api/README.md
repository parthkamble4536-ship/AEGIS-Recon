# AEGIS-Recon API Reference

Base URL: `http://127.0.0.1:8000/api`  
Interactive docs: `http://127.0.0.1:8000/api/docs`

## Authentication & Rate Limiting

- **Authentication**: All endpoints **except `GET /api/health`** consistently enforce `X-API-Key` (constant-time UTF-8 `secrets.compare_digest`). Leave `API_KEY` blank for local dev (`API_KEY_REQUIRED=false`), or set both `API_KEY` and `API_KEY_REQUIRED=true` in production (fails closed with HTTP 503 if misconfigured).
- **Rate Limits** (per client IP; `X-Forwarded-For` ignored unless direct peer is in `TRUSTED_PROXIES`; returns HTTP 429 with `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`):
  - Scan / enrichment (`POST /scans`, `POST /findings/{id}/enrich`): `10/min` (`RATE_LIMIT_SCAN_PER_MINUTE`)
  - Write / mutate (`POST/PUT/DELETE /assets`, `PATCH /findings/...`, `POST /findings/{id}/evidence`): `30/min` (`RATE_LIMIT_WRITE_PER_MINUTE`)
  - Read (`GET` endpoints): `120/min` (`RATE_LIMIT_READ_PER_MINUTE`)

---

## Scans

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/scans` | List all scans |
| `POST` | `/scans` | Start a new scan |
| `GET` | `/scans/{id}` | Get scan details |
| `GET` | `/scans/{id}/diff?baseline={id}` | Compare two scans |

### POST /scans
```json
{
  "target": "192.168.1.1",
  "profile": "standard"
}
```
Profiles: `quick`, `standard`, `thorough`

### GET /scans/{id}/diff
Query params: `baseline` (required) — ID of the baseline scan to compare against.

Returns: `{ summary, new_findings, resolved_findings, persistent_findings, changed_findings, new_services, removed_services }`

---

## Findings

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/findings/{scan_id}` | Get findings for a scan |
| `POST` | `/findings/{scan_id}/enrich` | Trigger CVE enrichment |
| `GET` | `/findings/detail/{id}` | Get single finding detail |
| `PATCH` | `/findings/{id}/status` | Update analyst status |
| `PATCH` | `/findings/{id}/decision` | Record analyst decision |
| `PATCH` | `/findings/{id}/remediation` | Set remediation guidance |
| `GET` | `/findings/{id}/history` | Get status/decision audit trail |
| `GET` | `/findings/{id}/evidence` | Get all hash-chained evidence for finding |
| `POST` | `/findings/{id}/evidence` | Add analyst evidence (canonical SHA-256 + chain) |
| `GET` | `/findings/{id}/evidence/verify` | Verify SHA-256 hash chain & HMAC signatures |
| `GET` | `/findings/{id}/why` | "Why did AEGIS flag this?" (with chain integrity status) |
| `GET` | `/audit/verify` | Verify global append-only `audit_log` hash chain |

### PATCH /findings/{id}/status
```json
{
  "status": "triaged",
  "changed_by": "analyst",
  "reason": "Reviewed — in scope"
}
```
Valid statuses: `new` | `triaged` | `verified` | `remediation_planned` | `remediated` | `closed` | `false_positive` | `accepted_risk`

### PATCH /findings/{id}/decision
```json
{
  "decision": "false_positive",
  "decision_reason": "Debian backports fix",
  "decided_by": "alice",
  "false_positive_reason": "backported_patch"
}
```
Valid decisions: `pending` | `verify` | `false_positive` | `accept_risk` | `remediate` | `snooze`

Valid false_positive_reason: `incorrect_version` | `backported_patch` | `not_applicable` | `compensating_control` | `duplicate` | `other`

### PATCH /findings/{id}/remediation
```json
{
  "vendor": "Apache Software Foundation",
  "fixed_version": "2.15.0",
  "advisory_url": "https://logging.apache.org/log4j/2.x/security.html",
  "recommended_action": "Upgrade log4j to 2.15.0 or later"
}
```
All fields optional. Data must come from trusted sources — not AI.

---

## Assets

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/assets` | List all assets |
| `POST` | `/assets` | Create asset |
| `GET` | `/assets/{id}` | Get asset |
| `PUT` | `/assets/{id}` | Update asset |
| `DELETE` | `/assets/{id}` | Delete asset |

### POST /assets
```json
{
  "hostname": "web-prod-01",
  "ip": "10.0.1.50",
  "environment": "PRODUCTION",
  "criticality": "CRITICAL",
  "owner": "Platform Team",
  "business_service": "Customer Portal",
  "internet_exposed": true,
  "notes": "Primary public-facing web server"
}
```
Environments: `LAB` | `DEV` | `TEST` | `STAGING` | `PRODUCTION`  
Criticality: `LOW` | `MEDIUM` | `HIGH` | `CRITICAL`

---

## Reports

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/reports/{scan_id}/json` | Download JSON report |
| `GET` | `/reports/{scan_id}/html` | Download HTML report |
| `GET` | `/reports/{scan_id}/analysis` | AI analysis for scan |

---

## Health

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | System health check |


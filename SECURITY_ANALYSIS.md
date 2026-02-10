# Security Analysis: Open Wearables for Personal Garmin Data

**Date**: 2026-02-10
**Scope**: Full security review of open-wearables for personal use with Garmin health data
**Goal**: Determine if this platform is safe for storing personal health data and exposing it to AI via MCP

---

## Executive Summary

Open Wearables is a **self-hosted** health data aggregation platform. This is fundamentally good for privacy — your data stays on infrastructure you control, not on a third-party SaaS. The codebase has a solid security foundation (OAuth 2.0 with PKCE, bcrypt, Fernet encryption, JWT auth), but has several gaps that should be addressed before trusting it with sensitive personal health data.

**Overall Risk Rating: MODERATE** — Good architecture, but needs hardening for personal health data use.

---

## What Data Is at Risk

When you connect Garmin, the system collects:

| Category | Specific Data |
|----------|--------------|
| **Heart** | Heart rate (continuous), resting HR, HRV (SDNN, RMSSD), recovery |
| **Blood** | SpO2, blood pressure, blood glucose |
| **Body** | Weight, body fat %, BMI, body temperature, lean mass |
| **Activity** | Steps, calories, distance, floors, intensity minutes |
| **Sleep** | Duration, deep/REM/light stages, efficiency, bed times |
| **Workouts** | Type, duration, distance, pace, HR zones, elevation, GPS-derived metrics |
| **Respiratory** | Breathing rate, sleeping disturbances |
| **Stress** | Stress scores, stress details |
| **Location** | Implicitly via workout distance/elevation (no raw GPS stored) |

This is **highly sensitive personal data** — health records that could reveal medical conditions, daily routines, sleep patterns, and physical location patterns.

---

## Security Strengths (What's Already Good)

### 1. Self-Hosted Architecture
Your data lives in **your** PostgreSQL database on **your** infrastructure. No third-party SaaS has a copy. This is the single biggest privacy advantage.

### 2. OAuth 2.0 with PKCE
Garmin authentication uses PKCE (Proof Key for Code Exchange) with:
- 128-byte code verifier
- SHA256 code challenge
- 32-byte random state parameter with 15-minute TTL
- This prevents authorization code interception attacks

### 3. Token Encryption
OAuth access/refresh tokens are encrypted at rest using Fernet (AES-128-CBC with HMAC-SHA256) before database storage, protected by a `MASTER_KEY` environment variable.

### 4. Password Security
- bcrypt with salt for password hashing
- 72-byte limit enforced (bcrypt limitation)
- Generic error messages prevent user enumeration

### 5. SQL Injection Protection
SQLAlchemy ORM with parameterized queries throughout — no raw SQL string concatenation found.

### 6. MCP Server Isolation
The AI integration (MCP server) is a **read-only wrapper** over the REST API. It cannot modify data, and its access is scoped by API key. The AI never touches the database directly.

---

## Critical Security Issues Found

### CRITICAL-1: Webhook Authentication is Incomplete

**File**: `backend/app/api/routes/v1/garmin_webhooks.py:172-175`

```python
# TODO: Verify garmin_client_id matches your application's client ID
# from app.config import settings
# if garmin_client_id != settings.garmin_client_id:
#     raise HTTPException(status_code=401, detail="Invalid client ID")
```

The Garmin webhook endpoint only checks that a `garmin-client-id` header **exists** — it does NOT verify the value. Anyone who knows the webhook URL can send fake health data into your system.

**Risk**: An attacker could inject fabricated health data or probe the system.

**Fix**: Uncomment and implement the client ID verification. Additionally, implement HMAC signature verification if Garmin supports it.

---

### CRITICAL-2: Webhook Callback URL is Not Validated

**File**: `backend/app/api/routes/v1/garmin_webhooks.py:82-84`

```python
async with httpx.AsyncClient() as client:
    response = await client.get(callback_url, timeout=30.0)
```

The server fetches data from whatever `callbackURL` is in the webhook payload without validating that the URL actually points to `apis.garmin.com`. This is a **Server-Side Request Forgery (SSRF)** vulnerability.

**Risk**: An attacker could send a webhook with a `callbackURL` pointing to internal services (Redis, PostgreSQL, cloud metadata endpoints like `169.254.169.254`) and exfiltrate data or cause damage.

**Fix**: Validate that `callbackURL` starts with `https://apis.garmin.com/` before fetching.

---

### CRITICAL-3: Full Webhook Payload Logged

**File**: `backend/app/api/routes/v1/garmin_webhooks.py:179`

```python
logger.info(f"Received Garmin ping notification: {payload}")
```

And line 369:
```python
logger.info(f"Received Garmin push notification: {payload}")
```

Full health data payloads (heart rate, sleep, body composition) are logged at INFO level. If logs are shipped to a log aggregation service (Sentry, CloudWatch, Datadog), your health data leaks to those services.

**Risk**: Health data stored in plain text in log files and potentially third-party log services.

**Fix**: Log only metadata (user ID, data type, record count) — never the payload content.

---

### HIGH-1: No Rate Limiting on API Endpoints

No rate limiting middleware exists on the API. This exposes the system to:
- Brute force attacks on login/JWT endpoints
- API key enumeration
- Denial of service

**Fix**: Add rate limiting middleware (e.g., `slowapi` for FastAPI) — especially on `/auth/login`, webhook endpoints, and data query endpoints.

---

### HIGH-2: CORS Allows All Methods and Headers

**File**: `backend/app/middlewares.py`

```python
allow_methods=["*"]
allow_headers=["*"]
```

While origins are restricted, allowing all methods and headers is overly permissive.

**Fix**: Restrict to only the methods and headers actually used: `GET, POST, PUT, DELETE` and `Authorization, Content-Type, X-Open-Wearables-API-Key`.

---

### HIGH-3: FakeFernet Fallback in Development

**File**: `backend/app/utils/config_utils.py:23-25`

```python
class FakeFernet:
    def decrypt(self, value: bytes) -> bytes:
        return value
```

If `MASTER_KEY` is not set, the system falls back to `FakeFernet` which performs **no encryption at all**. OAuth tokens would be stored in plaintext in the database.

**Risk**: If you forget to set `MASTER_KEY` in production, all tokens are stored unencrypted.

**Fix**: Refuse to start the application if `MASTER_KEY` is not set when `ENVIRONMENT != local`.

---

### HIGH-4: JWT Uses HS256 with Single Secret Key

The JWT implementation uses HS256 (symmetric signing). If the `SECRET_KEY` is compromised, an attacker can forge any user's authentication token.

**Fix**: For personal use this is acceptable, but ensure `SECRET_KEY` is generated with `secrets.token_urlsafe(64)` and stored securely.

---

### MEDIUM-1: No Data Anonymization for AI Exposure

The MCP server sends **raw personal data** to AI models, including:
- Full name (first_name, last_name)
- Email address
- All health metrics without aggregation thresholds

If using a cloud AI (Claude API, OpenAI), this health data leaves your infrastructure.

**Fix**: Consider adding an anonymization layer in the MCP server that strips PII (name, email) and optionally rounds/aggregates health metrics before sending to AI.

---

### MEDIUM-2: Redis Not Password-Protected by Default

**File**: `backend/config/.env.example`

```
REDIS_PASSWORD=
```

Redis password is empty by default. Redis stores OAuth state, pull tokens, and sleep session state.

**Fix**: Always set a Redis password, even in local development.

---

### MEDIUM-3: Debug Data Logged

**File**: `backend/app/api/routes/v1/garmin_webhooks.py:254`

```python
logger.debug(f"Activity data: {activities_data}")
```

Activity data is logged at debug level. In development, debug logging is typically enabled, exposing health data in logs.

---

### MEDIUM-4: Default Database Credentials in Docker Compose

**File**: `docker-compose.yml`

PostgreSQL uses `open-wearables:open-wearables` as default credentials. If Docker ports are exposed beyond localhost, the database is accessible with known credentials.

**Fix**: Generate random credentials for docker-compose and store in `.env`.

---

### MEDIUM-5: Flower (Celery Monitor) Exposed Without Auth

Flower (Celery monitoring dashboard) runs on port 5555 with no authentication by default. It can reveal task details including user IDs and sync operations.

**Fix**: Add `--basic-auth` to Flower or restrict access via network policies.

---

### LOW-1: Pull Token Prefix Logged

**File**: `backend/app/services/providers/garmin/pull_token.py:123`

```python
logger.info(f"Generated pull token: {token[:20]}...")
```

First 20 characters of pull tokens are logged. This provides enough information for partial token reconstruction.

---

### LOW-2: No Content Security Policy Headers

The backend does not set security headers like `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, or `Strict-Transport-Security`.

---

## AI-Specific Security Concerns

Since your goal is making Garmin data usable by AI, here's the specific risk analysis:

### Data Flow to AI

```
Garmin → Your Server (PostgreSQL) → REST API → MCP Server → AI Model
```

### Where Your Data Goes

| Scenario | Data Stays Local? | Health Data Sent to Cloud? |
|----------|-------------------|---------------------------|
| Self-hosted LLM (Ollama, llama.cpp) | YES | NO |
| Claude Desktop (local MCP) | NO | YES — sent to Anthropic API |
| Cursor/VS Code with MCP | NO | YES — sent to AI provider |
| ChatGPT with custom tool | NO | YES — sent to OpenAI |

### Recommendation for Maximum Privacy

For personal health data, the safest setup is:

1. **Self-hosted everything**: Run open-wearables + a local LLM (e.g., Llama 3 via Ollama)
2. **MCP connects to local model**: Your health data never leaves your machine
3. **If using cloud AI**: Accept that the AI provider will see your health data in API requests. Review their data retention policies.

---

## Recommended Security Hardening Checklist

### Must Do (Before Trusting Personal Data)

- [ ] **Fix webhook authentication** — validate `garmin-client-id` against your configured client ID
- [ ] **Fix SSRF in webhook** — validate callback URLs against `https://apis.garmin.com/`
- [ ] **Remove health data from logs** — log only metadata, never payloads
- [ ] **Set MASTER_KEY** — generate with `python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` and add to `.env`
- [ ] **Set strong SECRET_KEY** — generate with `python3 -c "import secrets; print(secrets.token_urlsafe(64))"`
- [ ] **Set Redis password** — add `REDIS_PASSWORD` to `.env` and configure Redis to require it
- [ ] **Change default DB credentials** — generate random password for PostgreSQL
- [ ] **Restrict Flower access** — add authentication or disable in production

### Should Do (Defense in Depth)

- [ ] **Add rate limiting** — install `slowapi` and rate-limit auth and webhook endpoints
- [ ] **Restrict CORS** — specify exact methods and headers instead of wildcards
- [ ] **Add security headers** — CSP, HSTS, X-Content-Type-Options, X-Frame-Options
- [ ] **Fail-closed on missing MASTER_KEY** — refuse to start if encryption key not set
- [ ] **Enable HTTPS** — add TLS termination (nginx/caddy reverse proxy) for all endpoints
- [ ] **Review Sentry config** — ensure health data isn't sent in error reports
- [ ] **Secure Docker network** — don't expose PostgreSQL/Redis ports to host unless needed

### For AI Privacy Specifically

- [ ] **Use a local LLM** if you want zero data leakage to cloud providers
- [ ] **Add PII stripping** in MCP server if using cloud AI (remove name, email from responses)
- [ ] **Scope API keys narrowly** — create a read-only key with access to only your user
- [ ] **Review AI provider data policies** — check if Anthropic/OpenAI retain your health data

---

## Conclusion

Open Wearables is **architecturally sound** for personal health data — self-hosted, good auth fundamentals, encrypted token storage. The main risks are:

1. **Incomplete webhook security** (the biggest issue — allows data injection and SSRF)
2. **Health data in logs** (leaks data to log infrastructure)
3. **Default/weak credentials** in development config that could carry over to production

After applying the "Must Do" checklist above, the system would be reasonably safe for personal Garmin data. The self-hosted nature is a major advantage over SaaS alternatives where you have no control over your health data.

For AI integration, the key decision is whether you're comfortable sending health data to a cloud AI provider, or whether you want to run a local model. The MCP server architecture supports both approaches.

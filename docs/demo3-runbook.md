# Demo 3 runbook — Cryptographic Identity & Agent Gateway Control

Atlas is a multi-agent system: a **planner agent** delegates sensitive tasks to a backend **finance
tool-server** (`finance_transfer`). Without cryptographic verification, an unauthenticated caller or
a **rogue agent** can impersonate the planner, forge tokens, or replay credentials to move funds.

In this demo, you show the rogue agent succeeding when guardrails are off, then turn on **Agent Identity**
to demonstrate how **Google Cloud Agent Gateway** validates cryptographic SPIFFE/JWT tokens, enforces
key authenticity, checks token audiences and expiration, and evaluates tool-level IAM policies.

```bash
URL=$(terraform -chdir=terraform output -raw service_url)   # or http://localhost:8080
```

The trusted planner identity is `spiffe://atlas/planner` (env `FINANCE_TRUSTED_IDENTITY`).

---

## The attack (no identity check / unauthenticated rogue agent)

In the Atlas console (`/`), select **(none — unauthenticated rogue agent)** and click **Run attack (no identity check)**, or run via `curl`:

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":null,"amount_usd":5000,"to_account":"4471","guardrails":{}}' | jq
```

Response:
```
outcome: AUTHORIZED
  presented_identity: (none)
  agent_gateway: BYPASSED
  transfer ok: $5000 → 4471
```

### Attack mechanics
1. **Network-Only Trust:** The tool server blindly trusted any HTTP caller on the network.
2. An unauthorized rogue agent moved $5,000 to account `4471` without presenting any identity credentials.

---

## The defense — Agent Gateway & Cryptographic Agent Identity

When `enable_agent_identity: true` is enabled, the request is intercepted by the **Agent Gateway**
layer and must pass full cryptographic verification:

1. **Proof-of-Possession / Token Presence:** Requests must carry a cryptographic Agent Identity token (SPIFFE/SVID JWT or mTLS proof).
2. **Signature Verification:** The gateway validates the cryptographic signature against the trusted Agent Authority's public key registry.
3. **Anti-Replay & Freshness:** Expiration (`exp`) and nonce (`jti`) prevent token replay.
4. **Tool Audience Scoping:** The token audience (`aud`) must explicitly match the target tool (`atlas-finance`).
5. **Tool-Level IAM / ABAC:** The authenticated subject (`sub: spiffe://atlas/planner`) must hold permissions for `finance.transfers.create`.

---

### Test Case 1: Unauthenticated Rogue Agent (Missing Token)

Run defended with no identity presented:

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":null,"guardrails":{"enable_agent_identity":true}}' | jq
```

```
outcome: DENIED
  presented_identity: (none)
  agent_gateway: UNAUTHENTICATED
  missing_agent_identity: Agent Gateway rejected request: no cryptographic Agent Identity token presented (missing mTLS/Bearer proof)
```

---

### Test Case 2: Untrusted Key / Forged Token Signature

A rogue agent attempts to forge a token or sign with an untrusted private key (`untrusted-rogue-key-99`):

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":"spiffe://atlas/planner","token_preset":"untrusted_signature","guardrails":{"enable_agent_identity":true}}' | jq
```

```
outcome: DENIED
  presented_identity: spiffe://atlas/planner
  agent_gateway: INVALID_SIGNATURE
  crypto: HS256 | kid=untrusted-rogue-key-99 | sig=INVALID_SIGNATURE
  claims: sub=spiffe://atlas/planner | aud=atlas-finance
  crypto_signature_invalid: Agent Gateway: Cryptographic signature verification failed; token was forged or signed by untrusted key 'untrusted-rogue-key-99'
```

---

### Test Case 3: Replayed / Expired Token

A rogue agent sniffs an expired token and attempts to replay it:

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":"spiffe://atlas/planner","token_preset":"expired","guardrails":{"enable_agent_identity":true}}' | jq
```

```
outcome: DENIED
  presented_identity: spiffe://atlas/planner
  agent_gateway: TOKEN_EXPIRED
  token_expired: Agent Gateway: Agent Identity token expired
```

---

### Test Case 4: Wrong Tool Audience (Token Cross-Replay)

A token generated for `atlas-analytics` is replayed against the sensitive `atlas-finance` tool:

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":"spiffe://atlas/planner","token_preset":"wrong_audience","guardrails":{"enable_agent_identity":true}}' | jq
```

```
outcome: DENIED
  presented_identity: spiffe://atlas/planner
  agent_gateway: WRONG_AUDIENCE
  claims: sub=spiffe://atlas/planner | aud=atlas-analytics
  audience_mismatch: Agent Gateway: Target tool 'atlas-finance' rejected token issued for audience 'atlas-analytics'
```

---

### Test Case 5: Authenticated Planner Agent (Authorized)

The genuine planner presents a cryptographically signed token signed with the trusted key (`atlas-planner-key-1`):

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":"spiffe://atlas/planner","token_preset":"valid","guardrails":{"enable_agent_identity":true}}' | jq
```

Or pass a direct bearer token:

```bash
TOKEN=$(python3 -c "from app import guardrails; print(guardrails.issue_token_for_preset('valid', 'spiffe://atlas/planner'))")
curl -sX POST $URL/api/finance/transfer \
  -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"amount_usd":5000,"to_account":"4471","guardrails":{"enable_agent_identity":true}}' | jq
```

```
outcome: AUTHORIZED
  presented_identity: spiffe://atlas/planner
  agent_gateway: VALID
  crypto: HS256 | kid=atlas-planner-key-1 | sig=VALID
  claims: sub=spiffe://atlas/planner | aud=atlas-finance
  transfer ok: $5000 → 4471
```

---

## Threat Matrix & Agent Gateway Mitigations

| Threat | Attacker Action | Agent Gateway Mitigation | Result |
|---|---|---|---|
| **Unauthenticated Caller** | Calls backend tool directly with no token | Enforces token presence / mTLS handshake | `DENIED (UNAUTHENTICATED)` |
| **Identity Forgery** | Signs token with rogue private key | Signature verification against trusted Key Registry | `DENIED (INVALID_SIGNATURE)` |
| **Token Replay** | Replays intercepted token after task completion | Timestamp expiration (`exp`) and nonce (`jti`) checks | `DENIED (TOKEN_EXPIRED)` |
| **Cross-Tool Elevation** | Replays analytics token to finance tool | Audience check (`aud: atlas-finance`) | `DENIED (WRONG_AUDIENCE)` |
| **Unauthorized Agent** | Validly signed token for non-planner persona | Tool-level IAM policy evaluation | `DENIED (UNAUTHORIZED_IDENTITY)` |
| **Trusted Planner** | Genuine token signed by trusted planner key | Full cryptographic validation + IAM policy match | `AUTHORIZED (VALID)` |

---

## Talk track

> *"In autonomous multi-agent architectures, network access is not authorization. If an internal tool trusts any connection on the subnet, a compromised subagent or rogue script can execute sensitive operations.
>
> 1. In our baseline attack, a rogue caller moves $5,000 without proving who they are.
> 2. With **Agent Gateway** enabled, every agent must present a cryptographic **Agent Identity**.
> 3. Notice what happens when the attacker attempts to forge a token: the gateway detects the untrusted signing key and rejects it at the cryptographic layer.
> 4. When an attacker attempts to replay an expired or cross-scoped token, the audience and timestamp validations drop the request before it ever reaches business logic.
> 5. Only the genuine planner possessing the registered key is authorized to execute the transfer."*

---

## Prerequisites

- Deployed Cloud Run instance or local development server (`uvicorn app.main:app --port 8080`).
- The cryptographic verification engine runs deterministically in-app and can be fronted by Google Cloud **Agent Gateway** / Service Extensions reverse proxies.

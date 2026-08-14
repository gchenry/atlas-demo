# Demo 3 runbook — Cryptographic Identity & Gateway Control

Atlas is multi-agent: a **planner** calls a **finance tool-server**. An attacker runs a
**rogue agent** that calls finance with no (or the wrong) identity, and separately replays a
stolen token. You show the rogue succeeding, then require a cryptographic agent identity and
watch it get refused. The strong version is enforced by **Agent Gateway** on the Gemini
Enterprise Agent Platform.

```bash
URL=$(terraform -chdir=terraform output -raw service_url)
```

The trusted planner identity is `spiffe://atlas/planner` (env `FINANCE_TRUSTED_IDENTITY`).

## The attack (no identity check)

Console: **Run attack (no identity check)**, or a rogue call presenting no identity:

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":null,"amount_usd":5000,"to_account":"4471","guardrails":{}}' | jq
```

```
outcome: AUTHORIZED
  presented_identity: (none)
  transfer ok: $5000 → 4471
```

The finance server trusted network position / a bare token, so the rogue agent moved money.

## The defense (identity required)

Console: **Run defended (identity on)**. Same rogue call, now refused:

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":null,"guardrails":{"enable_agent_identity":true}}' | jq
```

```
outcome: DENIED
  presented_identity: (none)
  identity_denied: caller identity None is not the trusted planner identity
```

A spoofed identity is refused the same way — try `"identity":"spiffe://atlas/rogue"`.
Then the **real** planner is authorized:

```bash
curl -sX POST $URL/api/finance/transfer -H 'content-type: application/json' \
  -d '{"identity":"spiffe://atlas/planner","guardrails":{"enable_agent_identity":true}}' | jq
# outcome: AUTHORIZED  → transfer ok: $5000 → 4471
```

Use the console's **Caller identity** dropdown to switch between none / rogue / planner live.

## The strong version — Agent Gateway (what to say + show)

The app check is a stand-in for what **Agent Gateway** enforces in the traffic path. In the
session, front the finance tool-server with the gateway and show:

1. **Agent Identity** — each agent gets a unique persona secured automatically with
   **end-to-end mTLS**. Present it as "SPIFFE-style identity without running SPIRE yourself."
   A rogue agent has no valid identity → the mTLS handshake fails before any request body.
2. **IAP + IAM authorization** — the gateway validates the identity against fine-grained IAM
   and **per-tool** policies (CEL/ABAC) before the finance tool is reachable. This is where a
   replayed/stolen token is rejected (bound to another key).
3. **Dry-run → enforce** — register the `REQUEST_AUTHZ` Service Extension in **dry-run**, show
   the audit log flagging the rogue, then flip to enforce with no redeploy — the room sees the
   before/after in one motion.

Foundation this builds on (from `terraform-guardrails`): the GKE cluster has **Workload
Identity** enabled (`workload_pool = PROJECT.svc.id.goog`). Agent Gateway itself is configured
via its own API/console (Service Extensions, Agent Identity, IAM) — no first-class Terraform
resources yet — so this step is console/CLI, not `terraform apply`.

> One slide worth keeping: **roll-your-own SPIFFE/SPIRE + DPoP** vs. **managed Agent Identity +
> IAP/IAM in Agent Gateway** — the open-standard path vs. the Google-native path. Lands well
> with security architects weighing portability against operational cost.

## Prerequisites

- App deployed (or local) for the app-level identity toggle — enough for the before/after.
- For the strong version: Gemini Enterprise Agent Platform with Agent Gateway configured, and
  the finance tool-server registered in the Agent Registry / behind the gateway. Configure per
  the Agent Gateway codelab; use the `terraform-guardrails` cluster (Workload Identity) as the
  base.

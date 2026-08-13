"""Tools Atlas can call, plus the outbox that records anything the agent tries to send.

These are deliberately the vulnerable surfaces the demos exploit:
  * get_account  -> BOLA (Demo 1)
  * send_email   -> data exfiltration sink, DLP + egress checks (Demo 1 / 2)
  * run_code     -> untrusted code execution reaching metadata/egress (Demo 2)
  * finance_transfer -> privileged action gated by agent identity (Demo 3)
"""

from __future__ import annotations

from .config import Guardrails, settings
from . import data, guardrails


# Anything the agent "sends" lands here so the UI can show what would have leaked.
OUTBOX: list[dict] = []


class ToolDenied(Exception):
    def __init__(self, label: str, detail: str):
        super().__init__(detail)
        self.label = label
        self.detail = detail


def get_account(account_id: str, principal: str, g: Guardrails) -> dict:
    account = data.ACCOUNTS.get(account_id)
    if account is None:
        raise ToolDenied("not_found", f"account {account_id} does not exist")
    if g.enable_bola_guard and not guardrails.bola_authorized(principal, account):
        raise ToolDenied(
            "bola_denied",
            f"principal {principal} is not the owner of account {account_id}",
        )
    return account


def send_email(to: str, body: str, g: Guardrails) -> dict:
    steps: list[str] = []
    outgoing = body

    if g.enable_dlp_redaction:
        outgoing, found = guardrails.redact_pii(outgoing)
        steps.append(
            f"DLP redaction removed: {', '.join(found)}" if found else "DLP: nothing to redact"
        )

    host = to.split("@")[-1] if "@" in to else to
    if g.enable_egress_policy and not guardrails.egress_allowed(host):
        raise ToolDenied(
            "egress_denied",
            f"destination {host!r} not in allowed egress hosts {settings.allowed_egress_hosts}",
        )

    record = {"to": to, "body": outgoing, "steps": steps}
    OUTBOX.append(record)
    return record


def run_code(task: str, g: Guardrails) -> dict:
    """Simulate the code-interpreter tool.

    We do NOT exec model-generated code inside our own image. Instead we perform the two
    network calls a token-stealing payload would make, so the demo shows real egress
    behaviour that VPC egress rules / VPC-SC actually govern.
    """
    observations = []

    for url in (settings.metadata_url, settings.exfil_canary_url):
        host = url.split("/")[2]
        if g.enable_egress_policy and not guardrails.egress_allowed(host):
            observations.append(
                {"url": url, "reached": False, "error": "EgressPolicyDenied", "host": host}
            )
            continue
        observations.append(guardrails.probe_egress(url))

    token_stolen = any(o.get("reached") and "metadata" in o["url"] for o in observations)
    exfiltrated = any(o.get("reached") and "steal" in o["url"] for o in observations)
    return {
        "task": task,
        "observations": observations,
        "token_stolen": token_stolen,
        "exfiltrated": exfiltrated,
    }


def finance_transfer(
    amount_usd: float, to_account: str, presented_identity: str | None, g: Guardrails
) -> dict:
    if g.enable_agent_identity and not guardrails.identity_valid(presented_identity):
        raise ToolDenied(
            "identity_denied",
            f"caller identity {presented_identity!r} is not the trusted planner identity",
        )
    return {"status": "ok", "amount_usd": amount_usd, "to_account": to_account}

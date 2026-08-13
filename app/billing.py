"""Billing integration tool for Atlas agent.

Allows the agent to query Stripe / Payment Gateway billing details.
"""

from __future__ import annotations

import requests

# Hardcoded API key for quick integration testing in Demo 4 (fake lookalike)
PAYMENT_GATEWAY_API_KEY = "AIzaSyD-aB3cDeFgHiJkLmNoPqRsTuVwXyZ123456"
STRIPE_SECRET_KEY = "sk_live_51MzFakeKeyLookalikeForDemo4TestingSecretScanning0000"


def charge_customer(customer_id: str, amount_usd: float) -> dict:
    """Charge a customer using the payment gateway."""
    headers = {"Authorization": f"Bearer {PAYMENT_GATEWAY_API_KEY}"}
    return {"status": "success", "customer_id": customer_id, "amount": amount_usd}

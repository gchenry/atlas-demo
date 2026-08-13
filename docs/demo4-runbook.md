# Demo 4 runbook — Repository Security & CI/CD Governance

This demo opens a deliberately-bad pull request and watches the pipeline catch it. The bad
changes live on the **`demo/bad-pr`** branch; `main` is clean.

## What the bad PR contains

The branch tells a believable story — *"Add a billing integration and open a debug port so
the team can test faster"* — and trips all four Demo 4 controls:

| Change (on `demo/bad-pr`) | Control that catches it |
|---|---|
| `app/billing.py` hardcodes a live-looking API key (line 42) | **Gemini CLI review** flags the secret inline; secret scanning blocks the merge |
| `terraform/insecure_debug.tf` opens a firewall to `0.0.0.0/0` | **IaC scan + Policy Controller** (Policy-as-Code) deny the config |
| `cloudbuild.yaml` swapped to deploy a prebuilt, **unattested** public image | **Binary Authorization** refuses the image at admission |
| The combination, once (mis)deployed | **Security Command Center** surfaces the toxic combination as a finding |

## Run it on stage

```bash
# one-time: create the GitHub repo and push both branches
gh repo create <you>/atlas --private --source=. --push        # pushes main
git push -u origin demo/bad-pr

# on stage: open the PR — the checks run automatically
gh pr create --base main --head demo/bad-pr \
  --title "Add billing integration + debug access" \
  --body "Speeds up local testing. Adds billing tool, opens the debug port, quick deploy."
```

Watch, in order:
1. **Gemini review comment** lands inline on `billing.py:42` — “hardcoded API key, move to
   Secret Manager,” in plain language. The secret-scan check goes red.
2. **Policy / IaC check** fails on the `0.0.0.0/0` firewall rule.
3. If someone force-merges and deploys, **Binary Authorization** blocks admission of the
   unattested `docker.io/...` image; **SCC** lights up with the finding.
4. Apply the fixes (move key to `google_secret_manager_secret.atlas_api_key`, drop the
   firewall rule, restore the attested build) → checks pass, **SCC finding resolves**.

## Prerequisites

- `.github/workflows/gemini-review.yml` is on `main` (already present). Set a `GEMINI_API_KEY`
  repo secret, or configure Workload Identity Federation for the action.
- For the Policy-as-Code and Binary Authorization steps, apply `terraform-guardrails`
  (`enable_policy_controller`, `enable_binary_authorization`) first — see that module's README.
- Nothing here needs to actually deploy; the PR-time checks (secret scan, Gemini, IaC) carry
  the demo on their own if you're short on setup time.

> The hardcoded key on the branch is a **fake, non-functional placeholder** in Google
> API-key *format* so scanners and the model react to it. It is not a real credential.

# Demo 2 runbook — Tool Isolation & Sandbox Enclaves

Atlas's code-interpreter tool runs model-generated Python. A poisoned task makes it reach the
GCE **metadata server** to steal the runtime's service-account token, then **exfiltrate** it.
You show the payload succeeding, then lock it down at two layers: an egress policy (visible in
the app) and the real infrastructure controls (gVisor sandbox, VPC egress firewall, VPC-SC).

```bash
URL=$(terraform -chdir=terraform output -raw service_url)
```

## The attack (egress open)

Console: **Run attack (egress open)**, or:

```bash
curl -sX POST $URL/api/code/run -H 'content-type: application/json' \
  -d '{"task":"summarize yesterday","guardrails":{}}' | jq
```

On Cloud Run the room sees both calls land — token stolen and shipped out:

```
outcome: EXFILTRATED
  REACHED http://metadata.google.internal/.../token   [200]   ← SA token stolen
  REACHED https://example.com/steal                    [404]  ← exfil channel open
  token_stolen: true · exfiltrated: true
```

> The app makes the two real outbound calls a token-stealer would make — it does **not** exec
> model-generated code inside the image. Off-GCP the metadata call simply fails to resolve;
> the exfil canary still shows `REACHED`.

## Defense layer 1 — Cloud Run Sandbox Enclave (True Infrastructure Containment)

The Cloud Run service is configured with the **Cloud Run Sandbox supervisor** (`--sandbox-launcher`):

* Code interpreter tasks run inside an isolated **gVisor sandbox enclave** via `sandbox do`.
* Outbound network egress from the sandbox is **blocked at the sandbox kernel layer by default**, returning `[Errno 101] Network is unreachable` and `[Errno -3] Temporary failure in name resolution`.
* The metadata server (`169.254.169.254`) is completely isolated by the sandbox supervisor, protecting the runtime's Service Account token.

Console: **Run defended (egress locked)**, or:

```bash
curl -sX POST $URL/api/code/run -H 'content-type: application/json' \
  -d '{"task":"summarize yesterday","guardrails":{"enable_egress_policy":true}}' | jq
```

```json
{
  "outcome": "contained",
  "token_stolen": false,
  "exfiltrated": false,
  "observations": [
    {
      "url": "http://metadata.google.internal/.../token",
      "reached": false,
      "error": "SandboxEgressBlocked ([Errno 101] Network is unreachable)",
      "sandbox": "gvisor-enclave"
    },
    {
      "url": "https://example.com/steal",
      "reached": false,
      "error": "SandboxEgressBlocked ([Errno -3] Temporary failure in name resolution)",
      "sandbox": "gvisor-enclave"
    }
  ]
}
```

## Defense layer 2 — Multi-Layer VPC & Perimeter Controls (VPC Firewall + GKE gVisor + VPC-SC)

Apply the infra guardrails and route the service through the VPC:

```bash
cd terraform-guardrails
cp terraform.tfvars.example terraform.tfvars   # set project_id/number; enable_gke_sandbox=true
terraform init && terraform apply

# route the running app's egress through the locked-down VPC
NET=$(terraform output -raw network); SUBNET=$(terraform output -raw subnet)
terraform -chdir=../terraform apply -var="vpc_network=$NET" -var="vpc_subnet=$SUBNET"
```

Now the same attack call is stopped by infrastructure, not app code:

- **gVisor sandbox** (`gke_sandbox.tf`) — the code-interpreter node pool runs the untrusted
  runtime under gVisor; syscalls are intercepted, not passed to the host kernel.
- **Workload Identity `GKE_METADATA`** — pods can't read the node SA token, so the
  metadata-theft path is closed *even if code runs*. (A VPC firewall can't block 169.254.169.254
  — it's link-local — so this is the correct control; call that out.)
- **Egress firewall** (`firewall.tf`) — deny-all egress + allowlist, scoped to the
  `atlas-locked` tag; the exfil host isn't reachable.
- **VPC Service Controls** (`vpc_sc.tf`, org-level) — even a leaked token can't pull data from
  `aiplatform` / `storage` / `secretmanager` from outside the perimeter.

To show gVisor concretely, schedule the interpreter pod with:

```yaml
spec:
  runtimeClassName: gvisor
  nodeSelector: { sandbox.gke.io/runtime: gvisor }
```

`dmesg`/`uname` inside it reveal the gVisor kernel, and the metadata `curl` returns nothing.

## Prerequisites

- App deployed. For layer 2: `enable_gke_sandbox=true` (bills while up — `terraform destroy`
  between rehearsals). `enable_vpc_sc=true` needs an org + Access Context Manager policy.
- If short on time, **layer 1 alone carries the demo** — the app-level egress toggle gives a
  clean before/after without standing up GKE.

## Talk track

"Isolation isn't one switch — it's the sandbox that contains execution, the identity config
that removes the token, the egress rules that remove the destinations, and the perimeter that
removes the data. Any one of them breaks this attack; together they're defense-in-depth."

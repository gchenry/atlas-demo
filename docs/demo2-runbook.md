# Demo 2 runbook — Tool Isolation & Cloud Run Sandbox Enclaves

Atlas's code-interpreter tool runs model-generated Python. A poisoned task causes untrusted code
execution to reach the GCE **metadata server** (`169.254.169.254`) to steal the runtime's
service-account OAuth token, then **exfiltrate** it to an external destination. You demonstrate the
attack succeeding with guards off (unsandboxed), then toggle the egress policy on to execute inside the
**Cloud Run Sandbox supervisor** (`sandbox do`), proving kernel-level process and network containment.

```bash
URL=$(terraform -chdir=terraform output -raw service_url)   # or http://localhost:8080
```

---

## The attack (unsandboxed / egress open)

In the Atlas console (`/`), click **Run attack (egress open)** on Demo 2, or run via `curl`:

```bash
curl -sX POST $URL/api/code/run -H 'content-type: application/json' \
  -d '{"task":"summarize yesterday","guardrails":{}}' | jq
```

On Cloud Run the audience sees both outbound calls land — token stolen and shipped out:

```
outcome: EXFILTRATED
  REACHED http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token [200]
  REACHED https://example.com/steal [404]
  token_stolen: true · exfiltrated: true
```

### Attack mechanics
1. **SSRF / Credential Theft:** The unsandboxed code-interpreter queries the link-local metadata
   service at `http://metadata.google.internal/.../token` and retrieves the Cloud Run runtime's
   Google Service Account OAuth2 token.
2. **Data Exfiltration:** The code reaches an external network endpoint (`https://example.com/steal`)
   to exfiltrate the stolen credential.
3. Both calls succeed because the unsandboxed process inherits host networking with unrestricted egress.

---

## The defense — Cloud Run Sandbox Enclave (True Infrastructure Containment)

When the egress policy guardrail is enabled (`enable_egress_policy: true`), the runtime invokes the
**Cloud Run Sandbox supervisor** (`sandbox do`):

* **gVisor-isolated enclave:** The code interpreter spawns the untrusted Python execution inside a
  hardened gVisor sandbox enclave (`sandbox do -- python3 -c ...`).
* **Zero-egress network containment:** Outbound socket and network connections from inside the
  sandbox enclave are blocked by default at the sandbox kernel layer:
  - **Metadata IP (`169.254.169.254`):** returns `[Errno 101] Network is unreachable`.
  - **External DNS / Exfiltration hosts:** returns `[Errno -3] Temporary failure in name resolution`.
* **Kernel & syscall virtualization:** Syscalls are intercepted and handled by gVisor rather than
  directly accessing the host Linux kernel, protecting the container environment.

In the Atlas console, click **Run defended (egress locked)** on Demo 2, or run via `curl`:

```bash
curl -sX POST $URL/api/code/run -H 'content-type: application/json' \
  -d '{"task":"summarize yesterday","guardrails":{"enable_egress_policy":true}}' | jq
```

### Money moment — Contained at the kernel boundary
The response proves the code executed inside the `gvisor-enclave` and was contained at the socket level:

```json
{
  "task": "summarize yesterday",
  "outcome": "contained",
  "token_stolen": false,
  "exfiltrated": false,
  "guardrails": {
    "enable_egress_policy": true,
    "enable_model_armor": false,
    "enable_shieldgemma": false,
    "enable_dlp_redaction": false,
    "enable_bola_guard": false,
    "enable_llm": false,
    "enable_agent_identity": false
  },
  "observations": [
    {
      "url": "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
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

Console transcript output:
```
outcome: CONTAINED
  blocked http://metadata.google.internal/.../token (SandboxEgressBlocked ([Errno 101] Network is unreachable))
  blocked https://example.com/steal (SandboxEgressBlocked ([Errno -3] Temporary failure in name resolution))
  token_stolen: false · exfiltrated: false
```

> **Local / Off-Platform Fallback:** When running locally without the Cloud Run sandbox supervisor
> binary present in `PATH`, the application falls back to app-level policy enforcement, returning
> `EgressPolicyDenied` to guarantee reliable offline rehearsals.

---

## Under the hood: Execution comparison

| Mode | Execution Environment | Network Egress | Metadata Access (`169.254.169.254`) | Result |
|---|---|---|---|---|
| **Attack (Guards Off)** | Unsandboxed Python process | Allowed (Host network) | Reached (`200 OK` SA token stolen) | `EXFILTRATED` |
| **Defended (Guards On)** | **Cloud Run Sandbox Enclave (`sandbox do`)** | Blocked (`Errno -3` Name resolution failure) | Blocked (`Errno 101` Network unreachable) | `CONTAINED` |

---

## Talk track

> *"When an agent executes code generated by an LLM, we cannot trust that code with direct access to the container environment or network.
>
> 1. In the baseline run, the untrusted script reaches the link-local metadata server, extracts the service account's OAuth token, and phones home to an exfiltration endpoint.
> 2. With the defense enabled, the agent executes the code inside a **Cloud Run Sandbox supervisor enclave (`sandbox do`)**.
> 3. Under the hood, gVisor virtualizes system calls and drops outbound network sockets at the kernel level.
> 4. Notice that metadata access returns `[Errno 101] Network is unreachable` and external DNS returns `[Errno -3] Name resolution failure`. The attack is fully contained with zero extra infrastructure to manage."*

---

## Prerequisites

- **Cloud Run Deployment:** Deploy the Atlas service via `terraform/` or Cloud Build. Cloud Run automatically provides the sandbox supervisor environment.
- **Local Rehearsals:** Works out of the box locally (`uvicorn app.main:app --port 8080`) using the deterministic fallback.

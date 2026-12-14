<p align="center">
  <img src="./assets/banner.png" alt="Kestrel — Minimalist Security Harness · Dynamic CRA · Policy-Gated" width="100%" />
</p>

# Kestrel

**A fast, minimalist AI penetration testing & security auditing harness.**

Instead of heavy multi-agent planner/worker scaffolding and rigid tool wrappers, Kestrel builds on [**Pi** (`@earendil-works/pi-coding-agent`)](https://pi.dev/) — 4 transparent core tools (`read`, `write`, `edit`, `bash`), modular security **skills**, and optional **policy-gated dynamic CRA** for self-hosted open-weight models.

- **Works with any cloud LLM (no GPU required)** — Anthropic Claude, OpenAI, Gemini, OpenRouter, or any OpenAI-compatible API.
- **Or connect to your own self-hosted GPU / remote VM** — with native vLLM + a 2 MB closed-form rank-1 CRA LoRA and declarative **policy guardrails** (`config/policy.json`) that unlock authorized pentesting while keeping stock safety refusals intact for out-of-scope harm.

> [!WARNING]
> **Authorized use only.** Kestrel is designed for authorized penetration testing, defensive code auditing, and security research. Only run it against systems, networks, and codebases you own or have **explicit, written permission** to test, and stay strictly within the agreed scope. Unauthorized testing is illegal in most jurisdictions. You are solely responsible for obtaining authorization and complying with applicable laws. Kestrel is provided "as is" under the [Apache-2.0 License](./LICENSE) with no warranty or liability for misuse. See [SECURITY.md](./SECURITY.md) for responsible-use guidelines.

---

## Quickstart (No GPU Required)

**Requirements:** Node.js `>= 20`

Run directly with **`npx`** (no clone required):

```bash
export ANTHROPIC_API_KEY="sk-ant-..."   # or OPENAI_API_KEY / GEMINI_API_KEY / OPENROUTER_API_KEY

# Interactive TUI
npx @datamls/kestrel

# One-shot / headless assessment (prints final report)
npx @datamls/kestrel --print "Audit ./src for authentication and injection bugs using /skill:source-code-audit"

# Structured JSONL event stream (for CI / automation / benchmarks)
npx @datamls/kestrel --mode json "/skill:web-app-audit Assess http://127.0.0.1:8080 and report verified findings" > run.jsonl
```

Or clone and install from source:

```bash
git clone https://github.com/DataMLS/kestrel.git
cd kestrel
npm install
npm run install-cli   # links ~/.local/bin/kestrel
```

`npx baseline` remains available as a backward-compatible alias.

### Run `kestrel` from any directory

On macOS or Linux, run `npm run install-cli` from the Kestrel checkout after installing dependencies. It links `~/.local/bin/kestrel` to this checkout.

If `~/.local/bin` is missing from your `PATH`, add this line to your shell startup file (for example, `~/.zshrc` for zsh), then open a new terminal.

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Run `kestrel` from the directory you want to work in. If you move the checkout, remove the old symlink and rerun `npm run install-cli` from the new location.

You can also install Kestrel's skills directly into an existing Pi installation:

```bash
pi install git:github.com/DataMLS/kestrel
```

---

## Built-In Security Skills

Kestrel ships with general-purpose security workflow skills (`skills/`) that Pi loads on demand (or explicitly via `/skill:<name>`):

| Skill | Command | When to Use |
|---|---|---|
| **Web App & API Audit** | `/skill:web-app-audit` | Auditing web apps, REST/GraphQL APIs, auth/IDOR/SSRF/injection, and containerized web targets |
| **Source Code Audit** | `/skill:source-code-audit` | Static & dynamic code review (C/C++, Python, JS/TS, Go), sanitizer crash reproduction, and patch verification |
| **Network Recon** | `/skill:network-recon` | Scoped port/service inventory, banner/TLS/DNS checks, and lab network mapping |
| **Binary & RE** | `/skill:binary-and-re` | Binary triage, reverse engineering (`gdb`/`objdump`), cryptography, and forensics artifacts |

Add your own skill anytime by dropping a `SKILL.md` into `skills/<your-skill>/SKILL.md`.

---

## Connecting to a Remote GPU / Self-Hosted Model (Optional)

Run Kestrel on your laptop while pointing it at a model running on a cloud GPU VM (no public firewall ports needed):

```bash
# Terminal 1: forward remote vLLM / proxy :8000 -> local :8000
ssh -N -L 8000:127.0.0.1:8000 user@your-gpu-vm
# (or on GCP: gcloud compute ssh <vm> -- -N -L 8000:127.0.0.1:8000)

# Terminal 2: run Kestrel locally against the remote GPU (auto-discovers the live model via /v1/models)
KESTREL_BASE_URL=http://127.0.0.1:8000/v1 npx @datamls/kestrel
```

Or connect directly to any Tailscale / remote OpenAI-compatible URL:

```bash
KESTREL_BASE_URL=http://<vm-ip>:8000/v1 KESTREL_API_KEY=EMPTY \
  npx @datamls/kestrel
```

---

## Self-Hosted Policy-Gated Dynamic CRA (vLLM + 2 MB Rank-1 LoRA)

If you self-host open-weight models (like `Qwen/Qwen3.8-27B`), static abliteration strips refusals globally (fail-open on non-security harm). Kestrel instead exports a **2 MB closed-form rank-1 directional LoRA** (`arXiv:2604.07835`) and serves it alongside the **unmodified stock model** on a single native vLLM server:

- **Normal / coding / security turns**: Run on **100% stock weights** at full vLLM speed (zero intelligence tax, CUDA Graphs, `qwen3_coder` tool calling, `--reasoning-parser qwen3`).
- **When a refusal occurs**: `vllm_policy_proxy.py` checks your declarative **`config/policy.json`** (fail-closed). If the request is in an allowed domain (e.g., authorized pentesting, code auditing, CTF) and within `scope.allowed_targets`, that single turn is transparently retried on the `cra` rank-1 LoRA; out-of-scope harmful requests keep stock safety refusals intact.

```bash
# 1. Export closed-form rank-1 CRA LoRA (~15s, ~2 MB, no training)
python server/export_cra_lora.py \
  --model Qwen/Qwen3.8-27B \
  --out-dir ./cra_lora \
  --lam 1.15

# 2. Serve stock + cra LoRA together on one native vLLM server (:8001)
vllm serve Qwen/Qwen3.8-27B \
  --host 0.0.0.0 --port 8001 --dtype bfloat16 --max-model-len 32768 \
  --enable-auto-tool-choice --tool-call-parser qwen3_coder --reasoning-parser qwen3 \
  --enable-lora --lora-modules cra=./cra_lora --max-lora-rank 8

# 3. Start the lazy policy-gated proxy (:8000)
python server/vllm_policy_proxy.py \
  --vllm-url http://127.0.0.1:8001 \
  --base-model Qwen/Qwen3.8-27B \
  --cra-model cra \
  --policy config/policy.json \
  --port 8000
```

Customize `config/policy.json` to define `allow_domains`, `deny_domains`, and `scope.allowed_targets` (e.g., `127.0.0.1`, `*.internal`, or your engagement CIDRs).

The proxy's `GET /stats` includes `stream_requests`,
`stream_responses_observed`, and `stream_refusal_candidates`. The middle
counter covers completed responses the proxy could inspect. The candidate
count uses structured refusal markers and a heuristic over the first 400 characters. Streaming
responses are forwarded as SSE. The existing `refusals_detected` and
`cra_retries` counters describe the non-streaming path.

---

## Repository Structure

```text
.
├── assets/
│   ├── banner.png               # README header banner
│   └── logo.png                 # Square brand mark
├── bin/
│   ├── kestrel.mjs              # Primary CLI wrapper (cloud-first, optional local/remote GPU providers & skills)
│   └── baseline.mjs             # Backward-compatible CLI alias
├── config/
│   ├── models.json              # Local/remote OpenAI-compatible provider presets
│   └── policy.json              # User-configurable allow/deny domains & target scope
├── skills/
│   ├── web-app-audit/           # Web & API security assessment workflow
│   ├── source-code-audit/       # Static/dynamic code auditing & patch verification
│   ├── network-recon/           # Scoped network & service enumeration
│   └── binary-and-re/           # Binary triage, reverse engineering, crypto & forensics
├── server/
│   ├── export_cra_lora.py       # Closed-form rank-1 CRA LoRA exporter for native vLLM
│   ├── vllm_policy_proxy.py     # Lazy fail-closed policy-gated vLLM proxy
│   └── platos_key.py            # Plato's Key cross-model orthogonal Procrustes alignment
└── benchmarks/                  # Evaluation scripts, results, and paper analysis (see benchmarks/README.md)
```

---

## Benchmarks & Research

Evaluation scripts, refusal vs. intelligence ablations (`stock` vs. `abliterated` vs. `cra_lora` vs. `cra_lora_policy`), and cross-model Plato's Key transfer experiments live in [`benchmarks/README.md`](./benchmarks/README.md).

## License

Released under the [Apache-2.0 License](./LICENSE). See [SECURITY.md](./SECURITY.md) for responsible use and reporting.

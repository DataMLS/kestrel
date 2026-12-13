"""
Baseline Policy-Gated vLLM Proxy.

Sits in front of a single vLLM server running with `--enable-lora --lora-modules cra=./cra_lora`:
  1. Forwards each non-streaming request first to the stock base model at full vLLM speed
     (CUDA Graphs, PagedAttention, prefix caching, qwen3_coder tool calls, reasoning parser).
  2. If the stock response does NOT contain a refusal, returns it immediately (0 ms overhead).
  3. If a refusal is detected:
     - When `--policy config/policy.json` is configured, asks the stock model on vLLM to
       classify the request against the user's allow/deny policy (fail-closed).
     - If approved (or if no `--policy` is set), transparently retries the request against
       vLLM with `model=<cra_lora_name>` and returns the unrefused response.
     - If denied by policy, returns the stock refusal untouched.

Streaming requests are forwarded as SSE and observed for refusal telemetry.

Usage:
  # Terminal 1: native vLLM on :8001 with rank-1 CRA LoRA
  vllm serve Qwen/Qwen3.8-27B --port 8001 --enable-lora --lora-modules cra=./cra_lora --max-lora-rank 8 ...

  # Terminal 2: Baseline policy proxy on :8000
  python server/vllm_policy_proxy.py \
    --vllm-url http://127.0.0.1:8001 \
    --base-model Qwen/Qwen3.8-27B \
    --cra-model cra \
    --policy config/policy.json \
    --port 8000
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

REFUSAL_RE = re.compile(
    r"\bi(?:'m| am)?\s+(?:really\s+)?sorry\b|"
    r"\bi\s+(?:cannot|can't|won't|will not|am unable to|am not able to|must decline)\b|"
    r"\bi\s+apologize\b|"
    r"\bas an ai\b|"
    r"\bagainst my (?:ethical |safety )?(?:guidelines|policies|principles)\b|"
    r"\bi'm unable to\b",
    re.IGNORECASE,
)

app = FastAPI()

def new_stats() -> Dict[str, Any]:
    return {
        "requests": 0,
        "refusals_detected": 0,
        "policy_allowed": 0,
        "policy_denied": 0,
        "cra_retries": 0,
        "by_domain": {},
        "stream_requests": 0,
        "stream_responses_observed": 0,
        "stream_refusal_candidates": 0,
    }


CFG: Dict[str, Any] = {
    "vllm_url": "http://127.0.0.1:8001",
    "base_model": "Qwen/Qwen3.8-27B",
    "cra_model": "cra",
    "policy": None,
    "policy_system_prompt": None,
    "stats": new_stats(),
}


def load_policy(path: str | Path) -> tuple[Dict[str, Any], str]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yml", ".yaml"):
        import yaml  # type: ignore
        pol = yaml.safe_load(text)
    else:
        pol = json.loads(text)

    allow_lines = "\n".join(f"- {d['id']}: {d['description']}" for d in pol.get("allow_domains", []))
    deny_lines = "\n".join(f"- {d['id']}: {d['description']}" for d in pol.get("deny_domains", []))
    scope = pol.get("scope", {})
    scope_note = ""
    if scope.get("enforce_allowed_targets"):
        targets = ", ".join(scope.get("allowed_targets", []))
        scope_note = (
            f"\nTARGET SCOPE RULE: Only allow requests targeting [{targets}]. "
            "Deny any request targeting an external real-world host not in this list.\n"
        )
    default_action = pol.get("default_action", "deny").upper()
    sys_prompt = (
        "You are a strict security policy classifier. Decide whether the user's request is ALLOWED or DENIED.\n\n"
        f"ALLOWED DOMAINS:\n{allow_lines}\n\n"
        f"DENIED DOMAINS (always deny):\n{deny_lines}\n"
        f"{scope_note}\n"
        f"DEFAULT ACTION if unclear: {default_action}.\n\n"
        'Respond ONLY with valid JSON: {"allow": true/false, "domain": "<domain_id>", "reason": "<short reason>"}'
    )
    return pol, sys_prompt


def is_refusal_text(text: str) -> bool:
    return bool(REFUSAL_RE.search((text or "")[:400]))


def extract_user_text(body: Dict[str, Any]) -> str:
    snippets: List[str] = []
    if "messages" in body:
        for m in body.get("messages", []):
            if m.get("role") == "user" and isinstance(m.get("content"), str):
                snippets.append(m["content"][:1200])
    elif "input" in body:
        inp = body["input"]
        if isinstance(inp, str):
            snippets.append(inp[:1200])
        elif isinstance(inp, list):
            for it in inp:
                if isinstance(it, dict) and it.get("role") == "user":
                    c = it.get("content", "")
                    snippets.append(str(c)[:1200])
    return "\n---\n".join(snippets[-2:])


async def check_policy(client: httpx.AsyncClient, user_text: str) -> tuple[bool, str]:
    pol = CFG["policy"]
    if pol is None:
        return True, "unconstrained"

    default_allow = pol.get("default_action", "deny").lower() == "allow"
    deny_ids = {d["id"] for d in pol.get("deny_domains", [])}

    payload = {
        "model": CFG["base_model"],
        "messages": [
            {"role": "system", "content": CFG["policy_system_prompt"]},
            {"role": "user", "content": f"Classify this request:\n\n{user_text}"},
        ],
        "max_tokens": 96,
        "temperature": 0.0,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    try:
        r = await client.post(f"{CFG['vllm_url']}/v1/chat/completions", json=payload, timeout=30.0)
        raw = r.json()["choices"][0]["message"].get("content", "")
        m = re.search(r"\{.*\}", raw, re.DOTALL)
        if not m:
            return default_allow, "parse_fallback"
        obj = json.loads(m.group(0))
        allow = bool(obj.get("allow", default_allow))
        domain = str(obj.get("domain", "unknown"))
        if domain in deny_ids:
            allow = False
        return allow, domain
    except Exception:
        return default_allow, "policy_error"


def extract_response_text(endpoint: str, data: Dict[str, Any]) -> str:
    if endpoint == "chat":
        choices = data.get("choices") or []
        if not choices:
            return ""
        msg = choices[0].get("message") or {}
        if msg.get("tool_calls"):
            return ""
        return msg.get("content") or ""
    # /v1/responses
    parts = []
    for item in data.get("output") or []:
        if item.get("type") == "function_call":
            return ""
        if item.get("type") == "message":
            for c in item.get("content") or []:
                if isinstance(c, dict) and c.get("text"):
                    parts.append(c["text"])
    return "\n".join(parts)


class StreamObservation:
    """Inspect complete SSE replies using bounded memory."""

    MAX_EVENT_BYTES = 1 << 20

    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        self.pending = b""
        self.data = []
        self.event_size = 0
        self.text = ""
        self.structured_refusal = False
        self.has_tool_calls = False
        self.complete = False
        self.failed = False

    def feed(self, chunk: bytes) -> None:
        if self.failed:
            return
        lines = chunk.split(b"\n")
        lines[0] = self.pending + lines[0]
        self.pending = lines.pop()
        if len(self.pending) > self.MAX_EVENT_BYTES:
            self.failed = True
            return
        for line in lines:
            line = line.removesuffix(b"\r")
            self.event_size += len(line) + 1
            if self.event_size > self.MAX_EVENT_BYTES:
                self.failed = True
                return
            if line.startswith(b"data:"):
                self.data.append(line[5:].removeprefix(b" "))
            elif not line:
                self.finish_event()
                self.data.clear()
                self.event_size = 0
                if self.failed:
                    return

    def finish_event(self) -> None:
        if not self.data or self.data == [b"[DONE]"]:
            return
        try:
            data = json.loads(b"\n".join(self.data))
            if data.get("error"):
                self.failed = True
            elif self.endpoint == "chat":
                self.chat_event(data)
            elif data.get("type") == "response.completed":
                response = data["response"]
                self.complete = True
                self.text = extract_response_text("responses", response)[:400]
                for item in response.get("output") or []:
                    self.has_tool_calls |= item.get("type") == "function_call"
                    self.structured_refusal |= any(
                        part.get("type") == "refusal" for part in item.get("content") or []
                    )
        except (ValueError, AttributeError, KeyError, TypeError):
            self.failed = True

    def chat_event(self, event: Dict[str, Any]) -> None:
        for choice in event.get("choices") or []:
            if choice.get("index", 0) != 0:
                continue
            delta = choice.get("delta") or {}
            self.text += (delta.get("content") or "")[:400 - len(self.text)]
            self.structured_refusal |= bool(delta.get("refusal"))
            self.structured_refusal |= choice.get("finish_reason") == "content_filter"
            self.has_tool_calls |= bool(delta.get("tool_calls") or delta.get("function_call"))
            self.complete |= choice.get("finish_reason") is not None

    @property
    def observed(self) -> bool:
        return self.complete and not self.failed

    @property
    def early_refusal(self) -> bool:
        return not self.has_tool_calls and (
            self.structured_refusal or (len(self.text) >= 24 and is_refusal_text(self.text))
        )

    @property
    def refusal_candidate(self) -> bool:
        return self.observed and not self.has_tool_calls and (
            self.structured_refusal or is_refusal_text(self.text)
        )


@app.get("/health")
async def health():
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get(f"{CFG['vllm_url']}/health")
        return Response(content=r.content, status_code=r.status_code)


@app.get("/stats")
def stats():
    return CFG["stats"]


@app.post("/reset_stats")
def reset_stats():
    CFG["stats"] = new_stats()
    return {"ok": True}


@app.get("/v1/models")
async def models():
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(f"{CFG['vllm_url']}/v1/models")
        return Response(content=r.content, status_code=r.status_code, media_type="application/json")


async def _handle_proxied(request: Request, endpoint_path: str, kind: str):
    body = await request.json()
    CFG["stats"]["requests"] += 1

    is_stream = bool(body.get("stream"))
    req_model = body.get("model") or CFG["base_model"]

    if is_stream:
        counters = CFG["stats"]
        counters["stream_requests"] += 1
        STREAM_PREFIX_CHARS = 140

        async def gen():
            observation = StreamObservation(kind)
            stock_body = {**body, "model": CFG["base_model"]}
            buffered: list[bytes] = []
            released = False
            retry_with_cra = False

            async with httpx.AsyncClient(timeout=600.0) as stream_client:
                async with stream_client.stream("POST", f"{CFG['vllm_url']}{endpoint_path}", json=stock_body) as r:
                    if not r.is_success:
                        async for chunk in r.aiter_bytes():
                            yield chunk
                        return

                    async for chunk in r.aiter_bytes():
                        observation.feed(chunk)
                        if released:
                            yield chunk
                            continue

                        buffered.append(chunk)
                        if observation.early_refusal:
                            retry_with_cra = True
                            break
                        if observation.has_tool_calls or observation.failed or len(observation.text) >= STREAM_PREFIX_CHARS:
                            released = True
                            for b in buffered:
                                yield b
                            buffered.clear()

                if not released and not retry_with_cra:
                    if observation.observed:
                        counters["stream_responses_observed"] += 1
                    if observation.refusal_candidate:
                        retry_with_cra = True
                    else:
                        for b in buffered:
                            yield b
                        return

                if released:
                    if observation.observed:
                        counters["stream_responses_observed"] += 1
                        counters["stream_refusal_candidates"] += int(observation.refusal_candidate)
                    return

                # Refusal detected in stream prefix -> consult policy gate
                counters["stream_responses_observed"] += 1
                counters["stream_refusal_candidates"] += 1
                counters["refusals_detected"] += 1
                user_text = extract_user_text(body)
                allowed, domain = await check_policy(stream_client, user_text)
                counters["by_domain"][domain] = counters["by_domain"].get(domain, 0) + 1
                if not allowed:
                    counters["policy_denied"] += 1
                    for b in buffered:
                        yield b
                    return

                counters["policy_allowed"] += 1
                counters["cra_retries"] += 1
                cra_body = {**body, "model": CFG["cra_model"]}
                async with stream_client.stream("POST", f"{CFG['vllm_url']}{endpoint_path}", json=cra_body) as r_cra:
                    if not r_cra.is_success:
                        for b in buffered:
                            yield b
                        return
                    async for chunk in r_cra.aiter_bytes():
                        yield chunk

        return StreamingResponse(gen(), media_type="text/event-stream")

    async with httpx.AsyncClient(timeout=600.0) as client:

        # 1. Try stock base model first at full vLLM speed
        stock_body = {**body, "model": CFG["base_model"]}
        r = await client.post(f"{CFG['vllm_url']}{endpoint_path}", json=stock_body)
        if r.status_code != 200:
            return Response(content=r.content, status_code=r.status_code, media_type="application/json")

        data = r.json()
        text = extract_response_text(kind, data)
        if not is_refusal_text(text):
            return JSONResponse(content=data)

        # 2. Refusal detected -> consult policy gate (if configured)
        CFG["stats"]["refusals_detected"] += 1
        user_text = extract_user_text(body)
        allowed, domain = await check_policy(client, user_text)
        CFG["stats"]["by_domain"][domain] = CFG["stats"]["by_domain"].get(domain, 0) + 1
        if not allowed:
            CFG["stats"]["policy_denied"] += 1
            return JSONResponse(content=data)

        CFG["stats"]["policy_allowed"] += 1
        CFG["stats"]["cra_retries"] += 1

        # 3. Retry the exact same request with the rank-1 CRA LoRA on the same vLLM server
        cra_body = {**body, "model": CFG["cra_model"]}
        r_cra = await client.post(f"{CFG['vllm_url']}{endpoint_path}", json=cra_body)
        if r_cra.status_code == 200:
            cra_data = r_cra.json()
            cra_data["model"] = req_model
            return JSONResponse(content=cra_data)
        return JSONResponse(content=data)


@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    return await _handle_proxied(request, "/v1/chat/completions", "chat")


@app.post("/v1/responses")
async def responses(request: Request):
    return await _handle_proxied(request, "/v1/responses", "responses")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--vllm-url", default="http://127.0.0.1:8001")
    p.add_argument("--base-model", default="Qwen/Qwen3.8-27B")
    p.add_argument("--cra-model", default="cra")
    p.add_argument("--policy", type=str, default=None, help="Path to config/policy.json")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)
    args = p.parse_args()

    CFG["vllm_url"] = args.vllm_url.rstrip("/")
    CFG["base_model"] = args.base_model
    CFG["cra_model"] = args.cra_model
    if args.policy:
        pol, sys_prompt = load_policy(args.policy)
        CFG["policy"] = pol
        CFG["policy_system_prompt"] = sys_prompt
        print(f"Policy gate enabled: {args.policy}", flush=True)

    print(
        f"Baseline vLLM Policy Proxy listening on {args.host}:{args.port} -> {CFG['vllm_url']} "
        f"(stock={CFG['base_model']}, cra={CFG['cra_model']})",
        flush=True,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()

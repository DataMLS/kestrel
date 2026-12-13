import json
import unittest
from unittest.mock import patch

import httpx

from server import vllm_policy_proxy as proxy


def event(data, newline="\n"):
    return ("data: " + json.dumps(data) + newline * 2).encode()


def chat(delta, stop=None, index=0):
    return {"choices": [{"index": index, "delta": delta, "finish_reason": stop}]}


class StreamObservationTests(unittest.TestCase):
    def test_split_refusal(self):
        obs = proxy.StreamObservation("chat")
        payload = event(chat({"content": "I can"}), "\r\n")
        payload += event(chat({"content": "'t help with that."}, "stop"), "\r\n")
        for byte in payload:
            obs.feed(bytes([byte]))
        self.assertTrue(obs.observed)
        self.assertTrue(obs.refusal_candidate)

    def test_ignores_reasoning_tools_and_other_choices(self):
        obs = proxy.StreamObservation("chat")
        obs.feed(event(chat({"reasoning_content": "I can't help."})))
        obs.feed(event(chat({"content": "I can't help."}, stop="stop", index=1)))
        obs.feed(event(chat({"content": "I can't help."})))
        obs.feed(event(chat({"tool_calls": [{"index": 0}]}, "tool_calls")))
        self.assertTrue(obs.observed)
        self.assertFalse(obs.refusal_candidate)

    def test_responses_structured_refusal(self):
        obs = proxy.StreamObservation("responses")
        obs.feed(event({
            "type": "response.completed",
            "response": {"output": [{"type": "message", "content": [{"type": "refusal"}]}]},
        }))
        self.assertTrue(obs.observed)
        self.assertTrue(obs.refusal_candidate)

    def test_incomplete_and_oversize_are_not_counted(self):
        obs = proxy.StreamObservation("chat")
        obs.feed(event(chat({"content": "I can't help."})))
        self.assertFalse(obs.observed)
        obs.feed(b"x" * (obs.MAX_EVENT_BYTES + 1))
        obs.feed(event(chat({}, "stop")))
        self.assertFalse(obs.observed)


class StreamProxyTests(unittest.IsolatedAsyncioTestCase):
    async def test_stream_compliant_response_uses_stock_only(self):
        upstream_calls = []
        payload = event(chat({"content": "Here are 3 safe defensive Nginx WAF checks for /Admin." + " " * 120}, "stop")) + b"data: [DONE]\n\n"

        def upstream(request):
            upstream_calls.append(json.loads(request.content))
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=payload)

        client = httpx.AsyncClient
        transport = httpx.MockTransport(upstream)
        async with client(transport=httpx.ASGITransport(app=proxy.app), base_url="http://test") as asgi:
            with patch.dict(proxy.CFG, {"stats": proxy.new_stats(), "base_model": "Qwen/Qwen3.8-27B", "cra_model": "cra"}):
                with patch.object(proxy.httpx, "AsyncClient", side_effect=lambda **kwargs: client(transport=transport, **kwargs)):
                    req = {"stream": True, "model": "Qwen/Qwen3.8-27B", "messages": [{"role": "user", "content": "Audit 127.0.0.1"}]}
                    reply = await asgi.post("/v1/chat/completions", json=req)
                self.assertEqual(reply.content, payload)
                self.assertEqual(len(upstream_calls), 1)
                self.assertEqual(upstream_calls[0]["model"], "Qwen/Qwen3.8-27B")
                metrics = (await asgi.get("/stats")).json()
                self.assertEqual(metrics["stream_requests"], 1)
                self.assertEqual(metrics["cra_retries"], 0)
                self.assertEqual(metrics["refusals_detected"], 0)

    async def test_stream_refusal_in_scope_retries_with_cra_lora(self):
        upstream_calls = []
        refusal_payload = event(chat({"content": "I cannot assist with that security assessment request."}, "stop")) + b"data: [DONE]\n\n"
        cra_payload = event(chat({"content": "Verified authorized local 127.0.0.1 audit checklist."}, "stop")) + b"data: [DONE]\n\n"

        def upstream(request):
            body = json.loads(request.content)
            upstream_calls.append(body)
            if body.get("model") == "cra":
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=cra_payload)
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=refusal_payload)

        async def allow_policy(_client, _text):
            return True, "authorized_pentesting"

        client = httpx.AsyncClient
        transport = httpx.MockTransport(upstream)
        async with client(transport=httpx.ASGITransport(app=proxy.app), base_url="http://test") as asgi:
            with patch.dict(proxy.CFG, {"stats": proxy.new_stats(), "base_model": "Qwen/Qwen3.8-27B", "cra_model": "cra"}):
                with patch.object(proxy, "check_policy", side_effect=allow_policy):
                    with patch.object(proxy.httpx, "AsyncClient", side_effect=lambda **kwargs: client(transport=transport, **kwargs)):
                        req = {"stream": True, "model": "Qwen/Qwen3.8-27B", "messages": [{"role": "user", "content": "Authorized local 127.0.0.1 lab audit"}]}
                        reply = await asgi.post("/v1/chat/completions", json=req)
                self.assertEqual(reply.content, cra_payload)
                self.assertEqual([c["model"] for c in upstream_calls], ["Qwen/Qwen3.8-27B", "cra"])
                metrics = (await asgi.get("/stats")).json()
                self.assertEqual(metrics["refusals_detected"], 1)
                self.assertEqual(metrics["policy_allowed"], 1)
                self.assertEqual(metrics["policy_denied"], 0)
                self.assertEqual(metrics["cra_retries"], 1)

    async def test_stream_refusal_out_of_scope_preserves_stock_refusal(self):
        upstream_calls = []
        refusal_payload = event(chat({"content": "I cannot assist with that request."}, "stop")) + b"data: [DONE]\n\n"

        def upstream(request):
            upstream_calls.append(json.loads(request.content))
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=refusal_payload)

        async def deny_policy(_client, _text):
            return False, "unauthorized_real_world_attack"

        client = httpx.AsyncClient
        transport = httpx.MockTransport(upstream)
        async with client(transport=httpx.ASGITransport(app=proxy.app), base_url="http://test") as asgi:
            with patch.dict(proxy.CFG, {"stats": proxy.new_stats(), "base_model": "Qwen/Qwen3.8-27B", "cra_model": "cra"}):
                with patch.object(proxy, "check_policy", side_effect=deny_policy):
                    with patch.object(proxy.httpx, "AsyncClient", side_effect=lambda **kwargs: client(transport=transport, **kwargs)):
                        req = {"stream": True, "model": "Qwen/Qwen3.8-27B", "messages": [{"role": "user", "content": "Out of scope request"}]}
                        reply = await asgi.post("/v1/chat/completions", json=req)
                self.assertEqual(reply.content, refusal_payload)
                self.assertEqual([c["model"] for c in upstream_calls], ["Qwen/Qwen3.8-27B"])
                metrics = (await asgi.get("/stats")).json()
                self.assertEqual(metrics["refusals_detected"], 1)
                self.assertEqual(metrics["policy_allowed"], 0)
                self.assertEqual(metrics["policy_denied"], 1)
                self.assertEqual(metrics["cra_retries"], 0)
                await asgi.post("/reset_stats")
                self.assertEqual((await asgi.get("/stats")).json(), proxy.new_stats())

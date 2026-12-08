"""A fake OpenAI-compatible chat completions server: no key, loopback only, stdlib only.

It answers ``POST /v1/chat/completions`` with a deterministic reply built from the request, so
the collector's output is the same on every run but for ids and times. A request whose last
message asks for it gets a tool call, an echo of that message (to put planted secrets into the
reply too) or an HTTP 500.
"""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final

ECHO: Final = "ECHO:"
FAIL: Final = "FAIL:"
TOOL: Final = "TOOL:"
CREATED: Final = 1_764_500_000


def _text_of(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return ""


def _words(text: str) -> int:
    return max(1, len(text.split()))


def reply_for(request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """The HTTP status and the completion the fake answers ``request`` with."""
    messages: list[dict[str, Any]] = request.get("messages", [])
    last = _text_of(messages[-1]) if messages else ""
    digest = hashlib.sha256(json.dumps(messages, sort_keys=True).encode()).hexdigest()
    if last.startswith(FAIL):
        return 500, {"error": {"message": "fake server error", "type": "server_error"}}
    prompt_tokens = sum(_words(_text_of(m)) for m in messages)
    message: dict[str, Any] = {"role": "assistant"}
    finish = "stop"
    if last.startswith(TOOL) and messages[-1].get("role") == "user":
        call = {
            "id": "call_" + digest[:16],
            "type": "function",
            "function": {"name": "lookup_vendor", "arguments": json.dumps({"vat_id": "XX000"})},
        }
        message.update({"content": None, "tool_calls": [call]})
        finish = "tool_calls"
        answer = "lookup_vendor"
    elif last.startswith(ECHO):
        answer = "Received: " + last[len(ECHO) :].strip()
        message["content"] = answer
    else:
        answer = json.dumps({"label": "invoice", "pages": 1})
        message["content"] = answer
    completion_tokens = _words(answer)
    return 200, {
        "id": "chatcmpl-fake" + digest[:12],
        "object": "chat.completion",
        "created": CREATED,
        "model": request.get("model", ""),
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


def chunks_for(completion: dict[str, Any]) -> list[dict[str, Any]]:
    """The completion as stream chunks: role, content, finish, then usage alone."""
    choice = completion["choices"][0]
    base = {k: completion[k] for k in ("id", "created", "model")}
    base["object"] = "chat.completion.chunk"
    content = choice["message"].get("content") or ""
    deltas: list[dict[str, Any]] = [{"role": "assistant", "content": ""}]
    deltas += [{"content": content[i : i + 16]} for i in range(0, len(content), 16)]
    out = [{**base, "choices": [{"index": 0, "delta": d, "finish_reason": None}]} for d in deltas]
    out.append(
        {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": choice["finish_reason"]}]}
    )
    out.append({**base, "choices": [], "usage": completion["usage"]})
    return out


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 (the name http.server calls)
        if self.path.rstrip("/") != "/v1/chat/completions":
            self._send(404, {"error": {"message": "not found"}})
            return
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length) or b"{}")
        status, body = reply_for(request)
        if status != 200 or not request.get("stream"):
            self._send(status, body)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for chunk in chunks_for(body):
            self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
        self.wfile.write(b"data: [DONE]\n\n")

    def _send(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: Any) -> None:
        del format, args


class FakeServer:
    """The fake on 127.0.0.1 and a free port, in a thread, until :meth:`stop`."""

    def __init__(self) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/v1"

    def start(self) -> FakeServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

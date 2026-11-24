"""Test-only downstream server (hand-written JSON-RPC over stdio) that sends what it is told.

``argv[1]`` is JSON: ``{"tools": [...], "result": {...}}``. An SDK server would refuse
to send some of what the tests need (a result that breaks the tool's output schema).
"""

from __future__ import annotations

import json
import sys
from typing import Any

SPEC: dict[str, Any] = json.loads(sys.argv[1])
METHOD_NOT_FOUND = -32601


def answer(method: str, params: dict[str, Any]) -> dict[str, Any] | None:
    if method == "initialize":
        return {
            "protocolVersion": params["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "raw", "version": "1"},
        }
    if method == "tools/list":
        return {"tools": SPEC["tools"]}
    if method == "tools/call":
        return dict(SPEC["result"])
    return {} if method == "ping" else None


for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request or "method" not in request:
        continue
    result = answer(request["method"], request.get("params") or {})
    reply: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
    if result is None:
        reply["error"] = {"code": METHOD_NOT_FOUND, "message": "method not found"}
    else:
        reply["result"] = result
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()

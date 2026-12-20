"""Zero-dependency stdio MCP server exposing memguard pre-write/pre-read screening."""
from __future__ import annotations
import json
import sys
from typing import Any
from memguard.core import scan_memory_records


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "memguard", "version": "1.0.0"}, "capabilities": {"tools": {}}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "screen_memory_records", "description": "Screen candidate or retrieved agent memory records for poisoning, hidden Unicode, conflicts, decay, and PII."},
        ]}}
    if method == "tools/call":
        args = req.get("params", {}).get("arguments", {})
        rep = scan_memory_records(args.get("records", []))
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        sys.stdout.write(json.dumps(handle_request(json.loads(line))) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

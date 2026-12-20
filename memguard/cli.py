"""CLI for memguard."""
from __future__ import annotations
import argparse
import json
import sys
from memguard.core import scan_memory_file, to_markdown, to_sarif


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="memguard", description="Firewall for AI agent memory poisoning, conflicts, decay, and PII creep.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="Scan a JSON, JSONL, or Markdown memory store.")
    s.add_argument("store_path")
    s.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    args = p.parse_args(argv)
    rep = scan_memory_file(args.store_path)
    if args.format == "sarif":
        print(to_sarif(rep, artifact_uri=args.store_path))
    elif args.format == "json":
        print(json.dumps(rep, indent=2))
    else:
        print(to_markdown(rep))
    return 0 if rep["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())

from __future__ import annotations

import argparse
import json
import sys

import requests

from .core import scan_one


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="paramdiff",
        description="High-signal parameter discovery + reflection triage. Prints findings; does not exploit.",
    )
    p.add_argument("--urls", required=True, help="File with URLs (one per line)")
    p.add_argument("--params", required=True, help="File with parameter names (one per line)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--delay", type=float, default=0.0, help="Delay between baseline and mutated request")
    p.add_argument("--json", dest="json_out", default=None, help="Write findings to JSON file")
    p.add_argument("--min-signal", type=float, default=0.98, help="Treat similarity < this as 'response changed' signal")
    p.add_argument("--max", type=int, default=0, help="Max tests (0 = no limit)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    with open(args.urls, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    with open(args.params, "r", encoding="utf-8") as f:
        params = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]

    sess = requests.Session()

    findings = []
    total = 0

    for u in urls:
        for p in params:
            total += 1
            if args.max and total > args.max:
                break
            try:
                fd = scan_one(sess, u, p, delay_s=args.delay, timeout=args.timeout)
            except Exception as e:
                print(f"[!] error url={u} param={p}: {e}", file=sys.stderr)
                continue

            changed = fd.body_similarity < args.min_signal
            reflected = fd.reflected_in_body or bool(fd.reflected_in_headers)

            if reflected or changed:
                findings.append(fd)
                flags = []
                if reflected:
                    flags.append("REFLECT")
                if changed:
                    flags.append("DIFF")
                print(f"[{','.join(flags)}] {fd.url}  sim={fd.body_similarity:.3f}  hdr={','.join(fd.reflected_in_headers) or '-'}")

        if args.max and total > args.max:
            break

    if args.json_out:
        out = [fd.__dict__ for fd in findings]
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

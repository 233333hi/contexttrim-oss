"""Minimal MIT CLI for ContextTrim OSS v1.0.0 (`pack`, `demo`, `self-test`)."""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
from typing import List, Optional

from .core import __version__, build_demo_preset, extract_python_skeleton, pack_context, pack_directory


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="contexttrim-oss",
        description="ContextTrim OSS v1.0.0 (MIT) — Offline AST-Aware Repo Context Packer & Token-Budget Knapsack",
    )
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_pk = sub.add_parser("pack", help="Pack a local directory strictly inside a token budget")
    p_pk.add_argument("path")
    p_pk.add_argument("--query", default="")
    p_pk.add_argument("--budget", type=int, default=8000)
    p_pk.add_argument("--mode", choices=("compact", "skeleton", "full"), default="compact")
    p_pk.add_argument("--format", choices=("xml", "markdown"), default="xml")
    p_pk.add_argument("--bundle-out", default=None)

    p_dm = sub.add_parser("demo", help="Run built-in offline demo preset")
    p_dm.add_argument(
        "--preset",
        choices=("monorepo_bugfix_8k", "python_ast_skeleton", "secret_config_strip"),
        default="monorepo_bugfix_8k",
    )

    sub.add_parser("self-test", help="Run offline pure-stdlib verification")

    args = ap.parse_args(argv)
    if args.subcmd == "pack":
        rep = pack_directory(
            Path(args.path),
            query=args.query,
            budget_tokens=args.budget,
            mode=args.mode,
            output_format=args.format,
        )
        if args.bundle_out:
            Path(args.bundle_out).write_text(rep.bundle_text, encoding="utf-8")
        print(json.dumps({k: v for k, v in rep.to_dict().items() if k != "bundle_text"}, indent=2))
        return 0 if rep.budget_respected else 1

    if args.subcmd == "demo":
        pre = build_demo_preset(args.preset)
        rep = pack_context(pre["files"], query=pre["query"], budget_tokens=pre["budget_tokens"], mode=pre["mode"])
        print(json.dumps({k: v for k, v in rep.to_dict().items() if k != "bundle_text"}, indent=2))
        return 0 if rep.budget_respected else 1

    p1 = build_demo_preset("monorepo_bugfix_8k")
    r1 = pack_context(p1["files"], query=p1["query"], budget_tokens=p1["budget_tokens"], mode=p1["mode"])
    p2 = build_demo_preset("python_ast_skeleton")
    for f_entry in p2["files"]:
        ast.parse(extract_python_skeleton(f_entry["content"]))
    p3 = build_demo_preset("secret_config_strip")
    r3 = pack_context(p3["files"], query=p3["query"], budget_tokens=p3["budget_tokens"], mode=p3["mode"])
    ok = r1.budget_respected and r1.files_excluded == 3 and len(r3.secrets_by_category) == 7
    print(json.dumps({"ok": ok, "version": __version__, "reduction_pct": r1.token_reduction_pct}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

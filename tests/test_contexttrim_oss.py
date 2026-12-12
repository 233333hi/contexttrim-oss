"""Standalone tests for ContextTrim OSS v1.0.0 (MIT Core)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

from contexttrim_oss import (
    __version__,
    build_demo_preset,
    extract_python_skeleton,
    pack_context,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_core_is_pure_stdlib_ast() -> None:
    assert __version__ == "1.0.0"
    tree = ast.parse((REPO_ROOT / "contexttrim_oss" / "core.py").read_text(encoding="utf-8"))
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    non_stdlib = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in stdlib:
                    non_stdlib.append(top)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".")[0]
            if top not in stdlib:
                non_stdlib.append(top)
    assert non_stdlib == []


def test_knapsack_ast_skeleton_and_secret_scrub() -> None:
    p1 = build_demo_preset("monorepo_bugfix_8k")
    r1 = pack_context(p1["files"], query=p1["query"], budget_tokens=p1["budget_tokens"], mode=p1["mode"])
    assert r1.budget_respected and r1.used_tokens <= r1.budget_tokens
    assert r1.files_excluded == 3 and r1.files_omitted_budget >= 1

    p2 = build_demo_preset("python_ast_skeleton")
    for f_entry in p2["files"]:
        skel = extract_python_skeleton(f_entry["content"])
        ast.parse(skel)
        assert len(skel) < len(f_entry["content"])

    p3 = build_demo_preset("secret_config_strip")
    r3 = pack_context(p3["files"], query=p3["query"], budget_tokens=p3["budget_tokens"], mode=p3["mode"])
    assert len(r3.secrets_by_category) == 7
    assert "<REDACTED_BEARER>" in r3.bundle_text and "<REDACTED_AWS_KEY>" in r3.bundle_text


def test_cli_self_test() -> None:
    cp = subprocess.run([sys.executable, "-m", "contexttrim_oss.cli", "self-test"], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=30)
    assert cp.returncode == 0, cp.stderr
    assert json.loads(cp.stdout)["ok"] is True

"""ContextTrim OSS v1.0.0 (MIT Core) — Offline AST-Aware Repo Context Packer & Exact Token-Budget Knapsack."""

from __future__ import annotations

from .core import (
    MODEL_INPUT_RATES,
    ContextPackReport,
    PackedFileResult,
    __version__,
    build_demo_preset,
    compress_file_content,
    estimate_cost_savings,
    estimate_tokens,
    extract_python_skeleton,
    is_excluded_path,
    pack_context,
    pack_directory,
    scrub_secrets,
)

__all__ = [
    "__version__",
    "MODEL_INPUT_RATES",
    "PackedFileResult",
    "ContextPackReport",
    "estimate_tokens",
    "is_excluded_path",
    "scrub_secrets",
    "extract_python_skeleton",
    "compress_file_content",
    "estimate_cost_savings",
    "pack_context",
    "pack_directory",
    "build_demo_preset",
]

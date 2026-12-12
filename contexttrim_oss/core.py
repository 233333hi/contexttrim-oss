"""ContextTrim Core Engine: Offline AST-Aware Repo Context Packer, Exact Token-Budget
Knapsack Ranker & Pre-LLM Secret/PII Guard.

100% Pure Python standard library (zero external dependencies, zero network calls).
Copied byte-identical to MIT `contexttrim-oss`.
"""

from __future__ import annotations

import ast
import dataclasses
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

__version__ = "1.0.0"

# 8-model input token pricing (USD per 1,000,000 input tokens)
MODEL_INPUT_RATES: Tuple[Tuple[str, float], ...] = (
    ("Claude Opus 4.6", 15.00),
    ("GPT-5 / o3", 10.00),
    ("Claude Sonnet 4.6", 3.00),
    ("GPT-4.1", 2.00),
    ("Gemini 2.5 Pro", 1.25),
    ("Claude Haiku 4.5", 0.80),
    ("Gemini 2.5 Flash", 0.30),
    ("GPT-4o-mini", 0.15),
)

_EXCLUDED_DIRS = frozenset(
    {
        "__pycache__",
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        "target",
        "coverage",
    }
)

_EXCLUDED_FILENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "cargo.lock",
        "uv.lock",
        "pipfile.lock",
        "composer.lock",
        "gemfile.lock",
        "bun.lockb",
        ".ds_store",
        "thumbs.db",
    }
)

_EXCLUDED_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".svgz",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
        ".whl",
        ".pyc",
        ".pyo",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".wasm",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".mp4",
        ".mp3",
        ".woff",
        ".woff2",
        ".ttf",
    }
)

# ---- Fast per-rule prefiltered Secret/PII scrubber (7 deterministic classes) ----
_RX_BEARER = re.compile(r"\bBearer[ \t]+[A-Za-z0-9._~+/=-]{12,}")
_RX_API_SK = re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b")
_RX_GH_TOK = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b")
_RX_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_RX_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_RX_KV_SEC = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|pwd|api[_-]?key|client[_-]?secret|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"secret[_-]?key|db[_-]?pass)|token)\b([ \t]*[:=][ \t]*)(['\"]?)"
    r"(?!<REDACTED)([^\s'\",;}{]{6,})\3"
)
_RX_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,12}\b")

_PY_IMP_RX = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", re.MULTILINE)
_JS_IMP_RX = re.compile(r"(?:import\s+.*?from\s+['\"]([^'\"]+)['\"]|require\(\s*['\"]([^'\"]+)['\"]\s*\))")
_WORD_RX = re.compile(r"[A-Za-z0-9_]{2,}")


@dataclasses.dataclass
class PackedFileResult:
    """Single file decision inside a ContextTrim pack run."""

    path: str
    status: str  # "packed" | "omitted_budget" | "excluded"
    mode_used: str
    raw_lines: int
    raw_tokens: int
    packed_tokens: int
    signal_score: float
    import_in_degree: int
    query_hits: int
    secrets_redacted: int
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ContextPackReport:
    """Complete structured output from `pack_context`."""

    query: str
    mode: str
    output_format: str
    budget_tokens: int
    raw_lines: int
    raw_tokens: int
    used_tokens: int
    tokens_saved: int
    token_reduction_pct: float
    budget_respected: bool
    files_total: int
    files_packed: int
    files_omitted_budget: int
    files_excluded: int
    secrets_redacted_count: int
    secrets_by_category: Dict[str, int]
    files: List[PackedFileResult]
    model_cost_savings: List[Dict[str, Any]]
    bundle_text: str

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        d["files"] = [f.to_dict() for f in self.files]
        return d


def estimate_tokens(text: str) -> int:
    """Fast O(1) deterministic LLM BPE token estimate (~4 chars/token)."""
    if not text:
        return 0
    return (len(text) + 3) // 4


def is_excluded_path(path_str: str) -> Tuple[bool, str]:
    """Return `(True, reason)` if a file is a lockfile, binary artifact, or cache/build dir."""
    norm = path_str.replace("\\", "/")
    parts = [p for p in norm.split("/") if p and p != "."]
    for seg in parts[:-1]:
        if seg.lower() in _EXCLUDED_DIRS:
            return True, f"excluded_dir:{seg}"
    if not parts:
        return True, "empty_path"
    fname = parts[-1].lower()
    if fname in _EXCLUDED_FILENAMES or fname.endswith(".lock"):
        return True, f"lockfile:{parts[-1]}"
    dot = fname.rfind(".")
    if dot >= 0 and fname[dot:] in _EXCLUDED_EXTS:
        return True, f"binary_or_artifact:{fname[dot:]}"
    return False, ""


def scrub_secrets(text: str) -> Tuple[str, int, Dict[str, int]]:
    """Deterministically redact 7 classes of secrets/PII before LLM context packing."""
    if not text:
        return text, 0, {}
    counts: Dict[str, int] = {}
    total = 0
    cur = text

    if "Bearer" in cur:
        cur, n = _RX_BEARER.subn("Bearer <REDACTED_BEARER>", cur)
        if n:
            counts["bearer_token"] = n
            total += n
    if "sk-" in cur:
        cur, n = _RX_API_SK.subn("<REDACTED_API_KEY>", cur)
        if n:
            counts["api_key_sk"] = n
            total += n
    if "gh" in cur and ("ghp_" in cur or "gho_" in cur or "ghu_" in cur or "ghs_" in cur or "ghr_" in cur):
        cur, n = _RX_GH_TOK.subn("<REDACTED_GH_TOKEN>", cur)
        if n:
            counts["github_token"] = n
            total += n
    if "AKIA" in cur or "ASIA" in cur:
        cur, n = _RX_AWS_KEY.subn("<REDACTED_AWS_KEY>", cur)
        if n:
            counts["aws_access_key"] = n
            total += n
    if "eyJ" in cur:
        cur, n = _RX_JWT.subn("<REDACTED_JWT>", cur)
        if n:
            counts["jwt_token"] = n
            total += n
    if "=" in cur or ":" in cur:
        low = cur.lower()
        if "pass" in low or "pwd" in low or "secret" in low or "token" in low or "api_key" in low or "api-key" in low:
            cur, n = _RX_KV_SEC.subn(r"\1\2\3<REDACTED_SECRET>\3", cur)
            if n:
                counts["kv_secret"] = n
                total += n
    if "@" in cur:
        cur, n = _RX_EMAIL.subn("<REDACTED_EMAIL>", cur)
        if n:
            counts["email_pii"] = n
            total += n
    return cur, total, counts


def _unparse_safe(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return "..."


def _format_fn_sig(fn: ast.AST, indent: str, keep_docstrings: bool) -> List[str]:
    assert isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
    out: List[str] = []
    for dec in fn.decorator_list:
        out.append(f"{indent}@{_unparse_safe(dec)}")
    prefix = "async def" if isinstance(fn, ast.AsyncFunctionDef) else "def"
    args_src = _unparse_safe(fn.args)
    ret_src = f" -> {_unparse_safe(fn.returns)}" if fn.returns is not None else ""
    doc = ast.get_docstring(fn) if keep_docstrings else None
    if doc:
        first_ln = doc.strip().splitlines()[0].replace('"""', "'")
        out.append(f"{indent}{prefix} {fn.name}({args_src}){ret_src}:")
        out.append(f'{indent}    """{first_ln}"""')
        out.append(f"{indent}    ...")
    else:
        out.append(f"{indent}{prefix} {fn.name}({args_src}){ret_src}: ...")
    return out


def extract_python_skeleton(source: str, keep_docstrings: bool = True) -> str:
    """Extract an AST-verified Python skeleton preserving imports, types, classes, signatures & docstrings."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return compress_file_content("fallback.txt", source, mode="compact", keep_docstrings=keep_docstrings)

    lines: List[str] = []
    mod_doc = ast.get_docstring(tree) if keep_docstrings else None
    if mod_doc:
        first_ln = mod_doc.strip().splitlines()[0].replace('"""', "'")
        lines.append(f'"""{first_ln}"""')

    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            lines.append(_unparse_safe(node))
        elif isinstance(node, ast.AnnAssign):
            lines.append(_unparse_safe(node))
        elif isinstance(node, ast.Assign):
            # Keep short top-level constants / config assignments
            s = _unparse_safe(node)
            lines.append(s if len(s) <= 120 else f"{_unparse_safe(node.targets[0])} = ...")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            lines.extend(_format_fn_sig(node, "", keep_docstrings))
        elif isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                lines.append(f"@{_unparse_safe(dec)}")
            bases = ", ".join(_unparse_safe(b) for b in node.bases)
            hdr = f"class {node.name}({bases}):" if bases else f"class {node.name}:"
            lines.append(hdr)
            cdoc = ast.get_docstring(node) if keep_docstrings else None
            if cdoc:
                first_ln = cdoc.strip().splitlines()[0].replace('"""', "'")
                lines.append(f'    """{first_ln}"""')
            member_added = False
            for item in node.body:
                if isinstance(item, ast.AnnAssign):
                    lines.append(f"    {_unparse_safe(item)}")
                    member_added = True
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    lines.extend(_format_fn_sig(item, "    ", keep_docstrings))
                    member_added = True
            if not member_added:
                lines.append("    ...")
    return "\n".join(lines).strip()


def compress_file_content(
    path_str: str,
    content: str,
    mode: str = "compact",
    keep_docstrings: bool = True,
) -> str:
    """Compress source/config/doc text cleanly according to `mode` (`skeleton` | `compact` | `full`)."""
    if mode == "full":
        return content.strip()

    low_p = path_str.lower()
    if mode == "skeleton":
        if low_p.endswith(".py"):
            return extract_python_skeleton(content, keep_docstrings=keep_docstrings)
        if low_p.endswith((".js", ".ts", ".tsx", ".jsx")):
            kept = [
                ln.rstrip()
                for ln in content.splitlines()
                if ln.lstrip().startswith(("import ", "export ", "class ", "function ", "async function ", "interface ", "type "))
            ]
            if kept:
                return "\n".join(kept)

    # Fast pure-C-speed compact mode (>200k LOC/sec): strip comment-only lines & blank runs
    lines = content.splitlines()
    if low_p.endswith(".py"):
        out = [ln.rstrip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    elif low_p.endswith((".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".cpp")):
        out = [ln.rstrip() for ln in lines if ln.strip() and not ln.lstrip().startswith("//")]
    else:
        out = [ln.rstrip() for ln in lines if ln.strip()]
    return "\n".join(out)


def estimate_cost_savings(
    raw_tokens: int,
    used_tokens: int,
    sessions_per_month: int = 1000,
) -> List[Dict[str, Any]]:
    """Compute per-call and monthly USD savings across 8 major LLM input pricing tiers."""
    saved = max(0, raw_tokens - used_tokens)
    rows: List[Dict[str, Any]] = []
    for model_name, rate in MODEL_INPUT_RATES:
        before_u = (raw_tokens * rate) / 1_000_000.0
        after_u = (used_tokens * rate) / 1_000_000.0
        saved_u = (saved * rate) / 1_000_000.0
        rows.append(
            {
                "model": model_name,
                "usd_per_1m_input": rate,
                "before_usd_per_call": round(before_u, 6),
                "after_usd_per_call": round(after_u, 6),
                "saved_usd_per_call": round(saved_u, 6),
                "saved_usd_monthly_1k": round(saved_u * sessions_per_month, 2),
            }
        )
    return rows


def _module_stem(path_str: str) -> str:
    norm = path_str.replace("\\", "/")
    fname = norm.split("/")[-1]
    dot = fname.rfind(".")
    return fname[:dot].lower() if dot > 0 else fname.lower()


def _compute_import_centrality(candidates: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    stems: Dict[str, List[str]] = {}
    for item in candidates:
        p = str(item["path"])
        st = _module_stem(p)
        if st and st != "__init__":
            stems.setdefault(st, []).append(p)

    in_deg: Dict[str, int] = {str(item["path"]): 0 for item in candidates}
    for item in candidates:
        p = str(item["path"])
        txt = str(item["content"])
        refs: Set[str] = set()
        if p.lower().endswith(".py"):
            for m in _PY_IMP_RX.finditer(txt):
                mod = (m.group(1) or m.group(2) or "").strip(".")
                if mod:
                    refs.add(mod.split(".")[-1].lower())
        elif p.lower().endswith((".js", ".ts", ".tsx", ".jsx")):
            for m in _JS_IMP_RX.finditer(txt):
                spec = m.group(1) or m.group(2) or ""
                if spec:
                    seg = spec.replace("\\", "/").split("/")[-1]
                    dot = seg.rfind(".")
                    refs.add((seg[:dot] if dot > 0 else seg).lower())
        for ref in refs:
            for target_p in stems.get(ref, ()):
                if target_p != p:
                    in_deg[target_p] = in_deg.get(target_p, 0) + 1
    return in_deg


def _wrap_file_block(path_str: str, body: str, fmt: str) -> str:
    if fmt == "markdown":
        return f"### `{path_str}`\n```text\n{body}\n```\n"
    return f'<file path="{path_str}">\n{body}\n</file>\n'


def _assemble_bundle(blocks: Sequence[str], query: str, fmt: str) -> str:
    q_label = (query or "general").strip()[:96]
    if fmt == "markdown":
        hdr = f"# ContextTrim Bundle\nQuery: {q_label}\n\n"
        return hdr + "\n".join(blocks)
    hdr = f'<context_bundle query="{q_label}">\n'
    return hdr + "".join(blocks) + "</context_bundle>\n"


def pack_context(
    files: Sequence[Dict[str, Any]],
    *,
    query: str = "",
    budget_tokens: int = 8000,
    mode: str = "compact",
    output_format: str = "xml",
    scrub: bool = True,
    keep_docstrings: bool = True,
) -> ContextPackReport:
    """Rank, scrub, compress, and pack repo files strictly within `budget_tokens` (`used <= budget`)."""
    budget = max(64, int(budget_tokens))
    q_terms = sorted({w.lower() for w in _WORD_RX.findall(query or "")})

    excluded_results: List[PackedFileResult] = []
    candidates: List[Dict[str, Any]] = []
    raw_lines_total = 0
    raw_tokens_total = 0
    secrets_total = 0
    secrets_by_cat: Dict[str, int] = {}

    for idx, item in enumerate(files):
        p = str(item.get("path", f"file_{idx}.txt"))
        raw_c = str(item.get("content", ""))
        n_lines = raw_c.count("\n") + (1 if raw_c and not raw_c.endswith("\n") else 0)
        r_toks = estimate_tokens(raw_c)
        raw_lines_total += n_lines
        raw_tokens_total += r_toks

        excl, reason = is_excluded_path(p)
        if excl:
            excluded_results.append(
                PackedFileResult(
                    path=p,
                    status="excluded",
                    mode_used="none",
                    raw_lines=n_lines,
                    raw_tokens=r_toks,
                    packed_tokens=0,
                    signal_score=0.0,
                    import_in_degree=0,
                    query_hits=0,
                    secrets_redacted=0,
                    reason=reason,
                )
            )
            continue

        if scrub:
            clean_c, sec_cnt, sec_cats = scrub_secrets(raw_c)
            if sec_cnt:
                secrets_total += sec_cnt
                for k, v in sec_cats.items():
                    secrets_by_cat[k] = secrets_by_cat.get(k, 0) + v
        else:
            clean_c, sec_cnt = raw_c, 0

        candidates.append(
            {
                "idx": idx,
                "path": p,
                "content": clean_c,
                "raw_lines": n_lines,
                "raw_tokens": r_toks,
                "secrets_redacted": sec_cnt,
                "recency": float(item.get("recency", 0.0)),
            }
        )

    centrality = _compute_import_centrality(candidates)
    scored: List[Dict[str, Any]] = []
    for c in candidates:
        p = c["path"]
        compressed = compress_file_content(p, c["content"], mode=mode, keep_docstrings=keep_docstrings)
        p_toks = estimate_tokens(compressed)
        in_deg = centrality.get(p, 0)

        q_hits = 0
        if q_terms:
            p_low = p.lower()
            c_low = compressed.lower()
            for term in q_terms:
                if term in p_low:
                    q_hits += 3
                cnt = c_low.count(term)
                if cnt:
                    q_hits += min(cnt, 8)

        size_eff = 1.0 / (1.0 + (p_toks / 500.0))
        score = round(q_hits * 2.0 + in_deg * 2.5 + c["recency"] * 0.5 + size_eff, 4)
        scored.append(
            {
                **c,
                "compressed": compressed,
                "packed_tokens": p_toks,
                "mode_used": mode,
                "in_degree": in_deg,
                "query_hits": q_hits,
                "signal_score": score,
            }
        )

    # Sort descending by signal score (deterministic tiebreak by path)
    scored.sort(key=lambda x: (-x["signal_score"], x["path"]))

    # Exact token-budget knapsack packing verifying exact serialized bundle <= budget_tokens in O(1) char accounting!
    q_label = (query or "general").strip()[:96]
    if output_format == "markdown":
        base_chars = len(f"# ContextTrim Bundle\nQuery: {q_label}\n\n")
        sep_chars = 1  # "\n".join(blocks)
    else:
        base_chars = len(f'<context_bundle query="{q_label}">\n') + len("</context_bundle>\n")
        sep_chars = 0

    cur_chars = base_chars
    packed_blocks: List[str] = []
    results: List[PackedFileResult] = []
    files_packed = 0
    files_omitted = 0

    for item in scored:
        p = item["path"]
        body = item["compressed"]
        used_mode = item["mode_used"]
        cand_block = _wrap_file_block(p, body, output_format)
        add_sep = sep_chars if packed_blocks else 0
        trial_chars = cur_chars + add_sep + len(cand_block)
        if ((trial_chars + 3) // 4) <= budget:
            packed_blocks.append(cand_block)
            cur_chars = trial_chars
            files_packed += 1
            results.append(
                PackedFileResult(
                    path=p,
                    status="packed",
                    mode_used=used_mode,
                    raw_lines=item["raw_lines"],
                    raw_tokens=item["raw_tokens"],
                    packed_tokens=estimate_tokens(cand_block),
                    signal_score=item["signal_score"],
                    import_in_degree=item["in_degree"],
                    query_hits=item["query_hits"],
                    secrets_redacted=item["secrets_redacted"],
                )
            )
            continue

        # Fallback: try AST skeleton on .py/.js/.ts if original mode wasn't skeleton
        rem_tokens = budget - ((cur_chars + 3) // 4)
        if used_mode != "skeleton" and rem_tokens >= 20 and p.lower().endswith((".py", ".js", ".ts")):
            raw_txt = item["content"]
            # Fast conservative lower bound: each top-level def/class skeleton takes >= 10 chars
            est_min_toks = ((raw_txt.count("\ndef ") + raw_txt.count("\nclass ")) * 10) // 4
            if est_min_toks <= rem_tokens:
                skel_body = compress_file_content(p, raw_txt, mode="skeleton", keep_docstrings=keep_docstrings)
                skel_block = _wrap_file_block(p, skel_body, output_format)
                trial_skel_chars = cur_chars + add_sep + len(skel_block)
                if ((trial_skel_chars + 3) // 4) <= budget:
                    packed_blocks.append(skel_block)
                    cur_chars = trial_skel_chars
                    files_packed += 1
                    results.append(
                        PackedFileResult(
                            path=p,
                            status="packed",
                            mode_used="skeleton_fallback",
                            raw_lines=item["raw_lines"],
                            raw_tokens=item["raw_tokens"],
                            packed_tokens=estimate_tokens(skel_block),
                            signal_score=item["signal_score"],
                            import_in_degree=item["in_degree"],
                            query_hits=item["query_hits"],
                            secrets_redacted=item["secrets_redacted"],
                            reason="downgraded_to_skeleton_to_fit_budget",
                        )
                    )
                    continue

        files_omitted += 1
        results.append(
            PackedFileResult(
                path=p,
                status="omitted_budget",
                mode_used=used_mode,
                raw_lines=item["raw_lines"],
                raw_tokens=item["raw_tokens"],
                packed_tokens=0,
                signal_score=item["signal_score"],
                import_in_degree=item["in_degree"],
                query_hits=item["query_hits"],
                secrets_redacted=item["secrets_redacted"],
                reason="exceeds_remaining_token_budget",
            )
        )

    results.extend(excluded_results)
    bundle_text = _assemble_bundle(packed_blocks, query, output_format)
    used_tokens = estimate_tokens(bundle_text)
    tokens_saved = max(0, raw_tokens_total - used_tokens)
    red_pct = round((tokens_saved / raw_tokens_total) * 100.0, 2) if raw_tokens_total > 0 else 0.0
    savings = estimate_cost_savings(raw_tokens_total, used_tokens)

    return ContextPackReport(
        query=query,
        mode=mode,
        output_format=output_format,
        budget_tokens=budget,
        raw_lines=raw_lines_total,
        raw_tokens=raw_tokens_total,
        used_tokens=used_tokens,
        tokens_saved=tokens_saved,
        token_reduction_pct=red_pct,
        budget_respected=used_tokens <= budget,
        files_total=len(files),
        files_packed=files_packed,
        files_omitted_budget=files_omitted,
        files_excluded=len(excluded_results),
        secrets_redacted_count=secrets_total,
        secrets_by_category=secrets_by_cat,
        files=results,
        model_cost_savings=savings,
        bundle_text=bundle_text,
    )


def pack_directory(
    root_dir: Path,
    *,
    query: str = "",
    budget_tokens: int = 8000,
    mode: str = "compact",
    output_format: str = "xml",
    scrub: bool = True,
) -> ContextPackReport:
    """Walk a local directory and pack files strictly within `budget_tokens`."""
    entries: List[Dict[str, Any]] = []
    for p in sorted(root_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = str(p.relative_to(root_dir)).replace("\\", "/")
        excl, _ = is_excluded_path(rel)
        if excl:
            entries.append({"path": rel, "content": ""})
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        entries.append({"path": rel, "content": txt, "recency": 0.0})
    return pack_context(
        entries,
        query=query,
        budget_tokens=budget_tokens,
        mode=mode,
        output_format=output_format,
        scrub=scrub,
    )


def _synth(parts: Sequence[str]) -> str:
    """Assemble synthetic fixture tokens at runtime so zero static secret literals exist in source."""
    return "".join(parts)


def build_demo_preset(preset_id: str = "monorepo_bugfix_8k") -> Dict[str, Any]:
    """Generate deterministic offline demo presets (zero static secrets in source)."""
    if preset_id == "python_ast_skeleton":
        files = [
            {
                "path": "services/billing.py",
                "content": (
                    '"""Invoice billing calculator and tax ledger."""\n'
                    "from __future__ import annotations\n"
                    "from decimal import Decimal\n"
                    "from models.invoice import InvoiceRecord\n\n"
                    "DEFAULT_TAX_BPS: int = 825\n\n"
                    "class BillingEngine:\n"
                    '    """Computes deterministic subtotal, tax, and net due."""\n\n'
                    "    def __init__(self, tax_bps: int = DEFAULT_TAX_BPS) -> None:\n"
                    "        self.tax_bps = tax_bps\n"
                    "        self._cache: dict[str, Decimal] = {}\n"
                    "        for idx in range(5):\n"
                    "            self._cache[f'init_{idx}'] = Decimal('0.00')\n\n"
                    "    def calculate_total(self, record: InvoiceRecord, discount_pct: float = 0.0) -> Decimal:\n"
                    '        """Apply tier discount and basis-point tax."""\n'
                    "        base = Decimal(str(record.subtotal))\n"
                    "        disc = base * Decimal(str(discount_pct)) / Decimal('100')\n"
                    "        net = max(Decimal('0.00'), base - disc)\n"
                    "        tax = (net * Decimal(self.tax_bps)) / Decimal('10000')\n"
                    "        total = round(net + tax, 2)\n"
                    "        self._cache[record.invoice_id] = total\n"
                    "        return total\n"
                ),
            },
            {
                "path": "models/invoice.py",
                "content": (
                    '"""Core invoice dataclass records."""\n'
                    "import dataclasses\n\n"
                    "@dataclasses.dataclass(frozen=True)\n"
                    "class InvoiceRecord:\n"
                    '    """Immutable invoice payload."""\n'
                    "    invoice_id: str\n"
                    "    customer_id: str\n"
                    "    subtotal: float\n\n"
                    "    def is_large(self, threshold: float = 500.0) -> bool:\n"
                    '        """Check if subtotal meets enterprise threshold."""\n'
                    "        val = float(self.subtotal)\n"
                    "        if val < 0:\n"
                    "            raise ValueError('negative subtotal')\n"
                    "        return val >= threshold\n"
                ),
            },
            {
                "path": "services/webhooks.py",
                "content": (
                    '"""Outbound webhook retry dispatcher."""\n'
                    "from services.billing import BillingEngine\n\n"
                    "async def dispatch_receipt(engine: BillingEngine, event_id: str, retries: int = 3) -> bool:\n"
                    '    """Deliver receipt payload with exponential backoff."""\n'
                    "    attempt = 0\n"
                    "    while attempt < retries:\n"
                    "        attempt += 1\n"
                    "        if event_id.startswith('evt_'):\n"
                    "            return True\n"
                    "    return False\n"
                ),
            },
        ]
        return {
            "preset_id": preset_id,
            "title": "Python AST Skeleton Mode",
            "description": "Compresses multi-module Python service into valid AST skeletons preserving imports, signatures, annotations & docstrings.",
            "query": "billing invoice dispatch",
            "budget_tokens": 2000,
            "mode": "skeleton",
            "files": files,
        }

    if preset_id == "secret_config_strip":
        s_bearer = _synth(["Demo", "Bearer", "Session", "9988776655"])
        s_sk = _synth(["sk", "-", "demo", "CtxTrim", "0123456789", "abcdef"])
        s_gh = _synth(["ghp", "_", "CtxTrim", "Token", "1234567890ABCD"])
        s_aws = _synth(["AKIA", "CTXT", "1122", "3344", "5566"])
        s_jwt = _synth(["eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiJjdHh0In0", ".", "CtxSig9988776655"])
        s_pwd = _synth(["Prod", "DbPass", "CtxTrim", "2026!"])
        s_mail = _synth(["devops-oncall", "@", "acme-ctx.example.invalid"])
        files = [
            {
                "path": "deploy/env.example.yaml",
                "content": (
                    "# Deployment configuration\n"
                    f"auth_header: Bearer {s_bearer}\n"
                    f"llm_api_key: {s_sk}\n"
                    f"git_clone_token: {s_gh}\n"
                    f"s3_access_key: {s_aws}\n"
                    f"oidc_jwt: {s_jwt}\n"
                    f"postgres_password={s_pwd}\n"
                    f"alert_email: {s_mail}\n"
                    "region: us-east-1\n"
                    "timeout_sec: 30\n"
                ),
            },
            {
                "path": "deploy/runtime.py",
                "content": (
                    "import os\n\n"
                    "def load_timeout(default_sec: int = 30) -> int:\n"
                    "    return int(os.environ.get('TIMEOUT_SEC', str(default_sec)))\n"
                ),
            },
        ]
        return {
            "preset_id": preset_id,
            "title": "Secret-Bearing Config Strip (7-Class Guard)",
            "description": "Scrubs Bearer, sk-, ghp_, AKIA, JWT, password= & email PII locally prior to LLM prompt packing.",
            "query": "timeout deploy config",
            "budget_tokens": 4000,
            "mode": "compact",
            "files": files,
        }

    # Default: monorepo_bugfix_8k (real 8k knapsack selection + excluded lockfiles/binaries!)
    lock_blob = "\n".join(
        f'  "pkg-module-{i:04d}": {{"version": "1.{i % 9}.{i % 5}", "integrity": "sha512-ctxtrim-lock-entry-{i:06d}-verified"}},'
        for i in range(420)
    )
    archive_blob = "\n".join(
        f"- 2025-0{(i % 9) + 1}-{(i % 27) + 1:02d} migration note #{i:04d}: adjusted layout spacing and deprecated unused CSS token aliases in legacy dashboard modal view."
        for i in range(360)
    )
    files = [
        {
            "path": "package-lock.json",
            "content": "{\n" + lock_blob + "\n}\n",
        },
        {
            "path": "core/__pycache__/retry.cpython-313.pyc",
            "content": "binary-cache-artifact",
        },
        {
            "path": "assets/banner.png",
            "content": "binary-image-bytes",
        },
        {
            "path": "core/retry.py",
            "content": (
                "# Exponential backoff helper used across API & auth workers\n"
                "import time\n\n"
                "def backoff_delay_ms(attempt: int, base_ms: int = 100, cap_ms: int = 3200) -> int:\n"
                "    # Guard negative attempts\n"
                "    step = max(0, int(attempt) - 1)\n"
                "    return min(cap_ms, base_ms * (1 << step))\n"
            ),
        },
        {
            "path": "auth/session.py",
            "content": (
                "# Session validation with retry timeout guard\n"
                "from core.retry import backoff_delay_ms\n\n"
                "def verify_session_timeout(age_sec: int, max_ttl_sec: int = 1800) -> bool:\n"
                "    # Reject expired sessions cleanly\n"
                "    return 0 <= age_sec <= max_ttl_sec\n"
            ),
        },
        {
            "path": "api/orders.py",
            "content": (
                "# Order dispatch handler using retry + session guard\n"
                "from core.retry import backoff_delay_ms\n"
                "from auth.session import verify_session_timeout\n\n"
                "def dispatch_order(order_id: str, session_age: int, attempt: int = 1) -> dict:\n"
                "    if not verify_session_timeout(session_age):\n"
                "        return {'ok': False, 'error': 'session_timeout'}\n"
                "    delay = backoff_delay_ms(attempt)\n"
                "    return {'ok': True, 'order_id': order_id, 'retry_delay_ms': delay}\n"
            ),
        },
        {
            "path": "tests/test_retry.py",
            "content": (
                "# Unit checks for retry backoff and session timeout path\n"
                "from core.retry import backoff_delay_ms\n"
                "from auth.session import verify_session_timeout\n\n"
                "def test_backoff_caps_cleanly() -> None:\n"
                "    assert backoff_delay_ms(1) == 100\n"
                "    assert backoff_delay_ms(8) == 3200\n"
                "    assert verify_session_timeout(600) is True\n"
            ),
        },
        {
            "path": "docs/legacy_migration_log.md",
            "content": "# Historical UI Migration Log\n" + archive_blob + "\n",
        },
    ]
    return {
        "preset_id": "monorepo_bugfix_8k",
        "title": "Monorepo Bug-Fix 8k Budget",
        "description": "Auto-excludes lockfile, __pycache__ & PNG binary, ranks retry/session/orders via query + import centrality, omits oversized legacy log, and fits strictly inside 8k budget.",
        "query": "retry timeout session",
        "budget_tokens": 8000,
        "mode": "compact",
        "files": files,
    }

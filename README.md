# ContextTrim OSS v1.0.0: Offline AST-Aware Repo Context Packer & Exact Token-Budget Knapsack

![ContextTrim Banner](docs/assets/contexttrim-github-og-1280x640.png)

**Pack any local repository strictly within an `8k`, `32k`, or `128k` LLM token budget using Python AST skeletons (`ast.parse`), import-graph centrality ranking, lockfile/binary auto-exclusion, and 7-class pre-LLM secret scrubbing — 100% pure Python stdlib with zero API calls.**

Pasting raw folders into AI coding prompts burns input tokens on `package-lock.json`, `__pycache__`, binaries, and unranked archive files — and risks leaking `.env` secrets. ContextTrim OSS ranks your repository offline at **700,000+ LOC/sec** and enforces `used_tokens <= budget_tokens` on the serialized XML or Markdown bundle.

- **Try Live in Browser (Zero Install):** [ContextTrim Live Sandbox](https://caliperdev.site/playgrounds/contexttrim_live_sandbox.html)
- **AI Developer Tools Portal:** [CaliperDev DevTools (`caliperdev.site/devtools.html`)](https://caliperdev.site/devtools.html)
- **Pro Edition Checkout (itch.io):** [https://lllooo165.itch.io/contexttrim-pro](https://lllooo165.itch.io/contexttrim-pro)

## Core Capabilities (Pure Python Stdlib, 0 External Deps)

1. **AST-Aware Compression (`skeleton` / `compact` / `full`)**: Extracts valid AST-parseable Python skeletons (imports, constants, classes, decorators, type annotations, signatures & docstrings) or strips comments/blanks at high speed.
2. **Exact Token-Budget Knapsack (`used_tokens <= budget_tokens`)**: Auto-excludes lockfiles, binaries & cache folders, ranks surviving files by query hits + import-graph in-degree + size efficiency, and falls back to skeletons automatically when needed to fit the cap.
3. **7-Class Pre-LLM Secret & PII Guard**: Locally scrubs `Bearer`, `sk-`, `ghp_`, `AKIA`, JWT, `password=`/`token=`, and emails before any prompt leaves your machine.

## 30-Second Quickstart

```bash
pip install -e .

# 1. Verify 8k knapsack, Python AST skeletons & 7-class secret guard (< 100 ms)
python -m contexttrim_oss.cli self-test

# 2. Pack a repo strictly inside an 8k token budget for a bug-fix query
python -m contexttrim_oss.cli pack ./my-repo --query "retry timeout session" --budget 8000 --mode compact --bundle-out bundle.xml

# 3. Extract Python AST skeletons into Markdown
python -m contexttrim_oss.cli pack ./my-repo --budget 32000 --mode skeleton --format markdown --bundle-out arch.md
```

## MIT Core vs ContextTrim Pro v1.0.0

![ContextTrim Pro Feature Card](docs/assets/contexttrim-feature-1200x675.png)

| Capability | ContextTrim OSS v1.0.0 (MIT, Free) | ContextTrim Pro v1.0.0 (`$19` Indie / `$49` Team / `$129` Org) |
|---|:---:|:---:|
| AST-Aware Repo Packer, Exact Knapsack & 7-Class Secret Guard | Included | Included |
| Printable Light/Dark HTML Context-Budget Scorecard (`--html-out`, 0 CDNs) | No | **Included (`contexttrim.report`)** |
| 8-Model Monthly API Cost-Savings Table, JSON Export & `benchmark` CLI | No | **Included** |
| Offline `CTXT` Ed25519 Commercial License (`1 / 5 / Unlimited` seats, 14-day refund) | MIT | **Included** |

- **Direct Checkout (itch.io, $19 Indie / $49 Team / $129 Org):** [https://lllooo165.itch.io/contexttrim-pro](https://lllooo165.itch.io/contexttrim-pro)
- **AI DevTools Hub:** [https://caliperdev.site/devtools.html](https://caliperdev.site/devtools.html)

## License

MIT License (see [LICENSE](LICENSE)).

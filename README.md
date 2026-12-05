# ZMB Standalone Codebase Auditor (`zmb_audit.py`)

[![PyPI version](https://img.shields.io/pypi/v/zmb-audit)](https://pypi.org/project/zmb-audit/)
[![GitHub release](https://img.shields.io/github/v/release/ADevBelgie/zmb-audit)](https://github.com/ADevBelgie/zmb-audit/releases)
[![Storefront & Docs](https://img.shields.io/badge/Storefront-Interactive_Rule_Explorer-0284c7)](https://adevbelgie.github.io/zmb-audit/)

A zero-dependency, standard-library-only static AST auditor that catches the exact failure modes AI coding agents introduce while passing unit tests.

Interactive Rule Explorer & Production Toolkits: [https://adevbelgie.github.io/zmb-audit/](https://adevbelgie.github.io/zmb-audit/)

## What It Catches

1. **Orphan Modules (`ZMB001`)**: Non-test Python modules imported by nothing across the repo (`allow_orphan_modules` configurable).
2. **Unresolved Repo-Class Attribute Calls (`ZMB002`)**: Method calls on classes defined inside your repository where the method does not exist (zero false positives on stdlib or third-party objects).
3. **Silent Exception Fallbacks (`ZMB003`)**: Broad `except Exception:` / `except:` blocks that swallow errors and return `[]`, `{}`, `None`, `""`, or `pass`, turning fatal runtime bugs into false-green tests.
4. **Custom `.zmb-audit.toml` Policy Rules (`ZMB004`, `ZMB005`)**: Enforce `forbidden_imports`, `banned_calls`, `ignore_paths`, `min_health_score`, `max_orphans`, `max_unresolved`, and `max_silent_fallbacks`.
5. **Hardcoded Secret & Unsafe Subprocess Detection (`ZMB006`, `ZMB007`)**: Catch hardcoded PATs/API keys/PEM blocks and `subprocess(..., shell=True)` / `eval()` / `exec()` in non-test Python files with native `--github-annotations` PR diff markers.
6. **Multi-Repo Audits & PR Markdown Summaries**: Audit multiple repositories in one command (`zmb-audit repo_a repo_b --markdown`) and populate GitHub Step Summaries automatically.

## Requirements

- Python 3.8+ (Stdlib only, zero runtime dependencies).

## Installation (`v0.5.0`)

```bash
# Run immediately with pipx (zero manual install)
pipx run zmb-audit . --strict

# Or install from PyPI
pip install zmb-audit

# Or download the standalone single-file script directly
curl -sLO https://raw.githubusercontent.com/ADevBelgie/zmb-audit/main/zmb_audit.py
```

## Usage

```bash
# Run via installed CLI entry point (auto-loads .zmb-audit.toml if present)
zmb-audit . --strict

# Explicitly pass a policy file & generate PR Markdown summary
zmb-audit . --config .zmb-audit.toml --markdown --out pr-summary.md --strict

# Audit multiple repositories together
zmb-audit ./service-a ./service-b ./agent-worker --markdown

# Output structured JSON
zmb-audit . --json

# Output SARIF v2.1.0 for GitHub Code Scanning
zmb-audit . --sarif --out zmb-audit.sarif

# Ignore repository .zmb-audit.toml for a clean baseline run
zmb-audit . --no-config
```

## Example `.zmb-audit.toml` Policy

```toml
[policy]
min_health_score = 80
max_orphans = 0
max_unresolved = 0
max_silent_fallbacks = 3
ignore_paths = ["migrations/*", "legacy/*"]
allow_orphan_modules = ["wsgi", "asgi", "*_cli"]
forbidden_imports = ["pickle", "telnetlib"]
banned_calls = ["eval", "exec", "os.system"]
```

## Drop-In GitHub Actions Marketplace & Code Scanning (SARIF + Step Summary)

```yaml
name: Agent Code Audit
on: [pull_request]
permissions:
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ADevBelgie/zmb-audit@v0.5.0
        with:
          strict: "true"
          config: ".zmb-audit.toml"
          sarif-file: zmb-audit.sarif
          markdown-file: zmb-summary.md
          write-step-summary: "true"
          github-annotations: "true"
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: zmb-audit.sarif
```

## Full Report, Governance Kit & Companion Packs

- **[Failure-Mode Report & Core Governance Kit (EUR 14)](https://devresser.gumroad.com/l/zmb-failure-mode-report)**: 10-chapter empirical postmortem (156+ autonomous cycles), Python 3.14 `sys.monitoring` live-path reachability tracer, cryptographic pre-commit guard, and two-arm benchmark starter.
- **[AI Agent, MCP & Guardrail SVG + React Icon System (EUR 12)](https://devresser.gumroad.com/l/xtwwd)**: 100 monochrome 24x24 `currentColor` SVGs across 10 engineering categories, React TSX/JSX components, dark-mode Architecture Sheet, and MIT license.
- **[AI Agent & MCP Security Fuzzing Pytest Matrix (EUR 17)](https://devresser.gumroad.com/l/nfowtv)**: Drop-in parameterized `pytest` suite covering 12 SSRF vectors, 10 path traversal vectors, 10 shell injection vectors, synthetic secret leaks, and AST tool-abuse payloads.
- **[Production IDE Agent Rules & AST Guardrails Pack (EUR 19)](https://devresser.gumroad.com/l/esfvby)**: Drop-in `CLAUDE.md`, `.cursorrules`, `.windsurfrules`, `AGENTS.md`, 3 stack overlays, buyer hook verification tests, and enforcing pre-commit AST hook.
- **[Hardened Python MCP Server Starter Kit (EUR 24)](https://devresser.gumroad.com/l/cqknxo)**: Zero-dependency egress allowlist, secret redaction, Windows hidden subprocess guards, JSON-RPC smoke tests, and 4 turnkey tools.
- **[LLM Coding Agent Evaluation & A/B Regression Suite (EUR 24)](https://devresser.gumroad.com/l/tajwqj)**: 15 isolated failure-mode tasks, unbiased `pass@k`, HTML/Markdown scorecards, runnable custom-arm examples, and full verification tests.
- **[Team/CI Policy Pack (EUR 29)](https://devresser.gumroad.com/l/yqrwka)**: Pre-tuned `.zmb-audit.toml` rulesets for LangChain, CrewAI, AutoGen, OpenAI Agents SDK, Pydantic AI, and Claude Code + bundled `zmb_audit.py v0.5.0` + sticky PR comment workflow + multi-repo HTML scorecard generator.

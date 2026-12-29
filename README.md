# ScanGuard

A modular Python CLI for **authorized defensive security testing** — parsing recon outputs, deduplicating/scoring findings in SQLite, and producing evidence-grounded Markdown/JSON vulnerability reports with optional AI summarization.

> **Authorization Notice:** Run ScanGuard only against systems you own or have explicit written authorization to assess.

## Architecture

- **`scanguard/cli.py`**: Typer + Rich terminal commands (`init`, `status`, `tools`, `recon`, `import`, `analyze`, `report`, `chat`, `config`, `prompt`, `doctor`).
- **`scanguard/parsers/`**: Safe parsers for Nmap XML (`defusedxml`), Nikto, Nuclei JSONL, WhatWeb (JSON/text), and HTTP security headers.
- **`scanguard/analysis/`**: Deduplication, CWE/OWASP mapping, severity scoring, and confidence estimation.
- **`scanguard/ai/`**: Provider abstraction (`offline` deterministic default, `gemini`, `groq`, `ollama`) with prompt-injection guardrails (`safety.py`): rejects instruction-override/offensive prompts and fences untrusted scan evidence inside randomized tags.
- **`scanguard/storage/`**: SQLite repository and schema migrations.
- **`scanguard/recon.py`**: Subprocess runner without `shell=True`, TLS verification enabled by default (no `curl -k`).

## Installation & Quick Start

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

scanguard init
scanguard doctor
scanguard import nmap examples/scans/sample_nmap.xml
scanguard analyze
scanguard report --format markdown --output report.md
```

## Testing & Linting

```bash
ruff check scanguard tests
pytest -v
```

## License

MIT — see [LICENSE](LICENSE).

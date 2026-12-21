# StackGuard

Service-agnostic, infrastructure-agnostic AI SRE control plane built with **FastAPI**, **LangGraph**, **LangChain**, and pluggable collector/executor adapters.

## Live Demo

**[https://stackguard.olender.it/](https://stackguard.olender.it/)** — hosted demo running in `mock` mode (offline simulation, executor in `dry_run`). Open the Replay Studio to browse the bundled demo scenarios.

## Architecture

- **`src/stackguard/core/`** — Control plane with **zero** knowledge of concrete services or protocols: `models`, `interfaces`, `redactor`, `policy`, `gateway`, `graph`, `orchestrator`, `monitor`, `inventory`.
- **`src/stackguard/adapters/`** — Pluggable adapters behind explicit capability contracts:
  - `mock` (offline CI/demo simulation)
  - `http_probe` (generic HTTP health probing)
  - `log_tail` (generic file log tail collector)
  - `docker` (generic Docker CLI/SSH/HTTP collector & executor)
  - `home_assistant` (optional plugin encapsulating all HA REST/WS logic)

See [ARCHITECTURE.md](ARCHITECTURE.md) for contracts, security boundaries, and extension points.

## Quick Start

```bash
cp .env.example .env
cp config/inventory.example.yaml config/inventory.yaml
uv sync --extra dev
uv run uvicorn stackguard.api:app --reload
```

- Set `STACKGUARD_MODE=mock` for offline/CI runs.
- Set `STACKGUARD_MODE=live` with `LLM_API_KEY` (or `OPENROUTER_API_KEY`) and/or `LOCAL_LLM_BASE_URL` for real LLM failover.
- Optional plugin examples live in `examples/` (copy entries into your gitignored `config/inventory.yaml`).

Run tests (including AST architecture boundary checks):

```bash
uv run pytest -v
```

## Real-World Usage

StackGuard running against a real Home Assistant instance: the agent detected
that a new Home Assistant version was available, triaged the incident, and
performed the update.

![StackGuard detecting and applying a Home Assistant update](docs/images/home_assistant_update_detected.png)
